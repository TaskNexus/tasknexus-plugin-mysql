use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, patch, post},
};
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions, MySqlRow};
use sqlx::{Column, Row, TypeInfo};
use tower::Layer;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::{NormalizePath, NormalizePathLayer};

const ALLOWED_PREFIXES: &[&str] = &["SELECT", "SHOW", "DESCRIBE", "DESC", "EXPLAIN", "WITH"];

const FORBIDDEN_KEYWORDS: &[&str] = &[
    "INSERT",
    "UPDATE",
    "DELETE",
    "REPLACE",
    "DROP",
    "ALTER",
    "CREATE",
    "TRUNCATE",
    "RENAME",
    "GRANT",
    "REVOKE",
    "LOCK",
    "UNLOCK",
    "CALL",
    "SET",
    "LOAD",
    "OUTFILE",
    "DUMPFILE",
    "HANDLER",
    "PREPARE",
    "EXECUTE",
    "DEALLOCATE",
    "INTO",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MySqlInstance {
    pub id: i64,
    pub name: String,
    pub slug: String,
    #[serde(default)]
    pub environment: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(skip_serializing)]
    pub password: String,
    #[serde(default)]
    pub default_database: String,
    #[serde(default = "default_charset")]
    pub charset: String,
    #[serde(default = "default_ssl_mode")]
    pub ssl_mode: String,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout: u64,
    #[serde(default = "default_read_timeout")]
    pub read_timeout: u64,
    #[serde(default = "default_max_rows")]
    pub max_rows: usize,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
    pub last_version: Option<String>,
    pub last_latency_ms: Option<u64>,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn default_charset() -> String {
    "utf8mb4".to_string()
}

fn default_ssl_mode() -> String {
    "preferred".to_string()
}

fn default_connect_timeout() -> u64 {
    5
}

fn default_read_timeout() -> u64 {
    15
}

fn default_max_rows() -> usize {
    500
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MySqlProjectBinding {
    pub id: i64,
    pub project: String,
    pub instance: i64,
    pub allowed_databases: Vec<String>,
    pub default_database: String,
    pub allow_custom_sql: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MySqlAuditLog {
    pub id: i64,
    pub instance: i64,
    pub instance_slug: String,
    pub project: Option<String>,
    pub source: String,
    pub database_name: String,
    pub action: String,
    pub sql_preview: String,
    pub row_count: usize,
    pub elapsed_ms: u64,
    pub succeeded: bool,
    pub error_message: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Default, Serialize, Deserialize)]
struct PersistedState {
    instances: Vec<MySqlInstance>,
    bindings: Vec<MySqlProjectBinding>,
    audit_logs: Vec<MySqlAuditLog>,
}

pub struct MySqlPluginState {
    pub data_dir: Option<PathBuf>,
    pub instances: DashMap<i64, MySqlInstance>,
    pub bindings: DashMap<i64, MySqlProjectBinding>,
    pub audit_logs: DashMap<i64, MySqlAuditLog>,
    next_id: AtomicI64,
}

impl Default for MySqlPluginState {
    fn default() -> Self {
        Self::new(None)
    }
}

impl MySqlPluginState {
    pub fn new(data_dir: Option<PathBuf>) -> Self {
        let state = Self {
            data_dir: data_dir.clone(),
            instances: DashMap::new(),
            bindings: DashMap::new(),
            audit_logs: DashMap::new(),
            next_id: AtomicI64::new(1),
        };
        if let Some(dir) = data_dir {
            let file = dir.join("mysql_state.json");
            if let Ok(text) = std::fs::read_to_string(&file) {
                if let Ok(persisted) = serde_json::from_str::<PersistedState>(&text) {
                    let mut max_id = 0i64;
                    for item in persisted.instances {
                        max_id = max_id.max(item.id);
                        state.instances.insert(item.id, item);
                    }
                    for item in persisted.bindings {
                        max_id = max_id.max(item.id);
                        state.bindings.insert(item.id, item);
                    }
                    for item in persisted.audit_logs {
                        max_id = max_id.max(item.id);
                        state.audit_logs.insert(item.id, item);
                    }
                    state.next_id.store(max_id + 1, Ordering::SeqCst);
                }
            }
        }
        state
    }

    fn alloc_id(&self) -> i64 {
        self.next_id.fetch_add(1, Ordering::SeqCst)
    }

    fn persist(&self) {
        let Some(dir) = &self.data_dir else {
            return;
        };
        let _ = std::fs::create_dir_all(dir);
        let snapshot = PersistedState {
            instances: self.instances.iter().map(|entry| entry.clone()).collect(),
            bindings: self.bindings.iter().map(|entry| entry.clone()).collect(),
            audit_logs: self.audit_logs.iter().map(|entry| entry.clone()).collect(),
        };
        if let Ok(text) = serde_json::to_string_pretty(&snapshot) {
            let _ = std::fs::write(dir.join("mysql_state.json"), text);
        }
    }

    fn record_audit(
        &self,
        instance_id: i64,
        instance_slug: String,
        project: Option<String>,
        source: &str,
        database_name: &str,
        action: &str,
        sql_preview: &str,
        row_count: usize,
        elapsed_ms: u64,
        succeeded: bool,
        error_message: String,
    ) {
        let id = self.alloc_id();
        self.audit_logs.insert(
            id,
            MySqlAuditLog {
                id,
                instance: instance_id,
                instance_slug,
                project,
                source: source.to_string(),
                database_name: database_name.to_string(),
                action: action.to_string(),
                sql_preview: sql_preview.chars().take(240).collect(),
                row_count,
                elapsed_ms,
                succeeded,
                error_message,
                created_at: Utc::now(),
            },
        );
        self.persist();
    }
}

fn strip_quoted_literals(sql: &str) -> Result<String, String> {
    let mut output = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    let mut in_single_quote = false;
    let mut in_double_quote = false;

    while let Some(character) = chars.next() {
        if in_single_quote {
            if character == '\\' {
                chars.next();
            } else if character == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                } else {
                    in_single_quote = false;
                    output.push(' ');
                }
            }
            continue;
        }
        if in_double_quote {
            if character == '\\' {
                chars.next();
            } else if character == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                } else {
                    in_double_quote = false;
                    output.push(' ');
                }
            }
            continue;
        }
        if character == '\'' {
            in_single_quote = true;
            continue;
        }
        if character == '"' {
            in_double_quote = true;
            continue;
        }
        output.push(character);
    }

    if in_single_quote || in_double_quote {
        return Err("SQL 字符串引号未闭合".to_string());
    }
    Ok(output)
}

pub fn validate_readonly_sql(raw_sql: &str) -> Result<String, String> {
    let trimmed = raw_sql.trim();
    if trimmed.is_empty() {
        return Err("SQL 语句不能为空".to_string());
    }
    let normalized = trimmed.trim_end_matches(';').trim();
    let stripped = strip_quoted_literals(normalized)?;

    if stripped.contains(';') {
        return Err("只读查询禁止执行多语句 SQL".to_string());
    }
    let block_comment_open = format!("{}{}", '/', '*');
    if stripped.contains("--") || stripped.contains(&block_comment_open) || stripped.contains('#') {
        return Err("只读查询禁止包含 SQL 注释语法".to_string());
    }

    let tokens: Vec<String> = stripped
        .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .filter(|token| !token.is_empty())
        .map(|token| token.to_ascii_uppercase())
        .collect();

    let first_token = tokens
        .first()
        .ok_or_else(|| "无法识别 SQL 语句类型".to_string())?;
    if !ALLOWED_PREFIXES.contains(&first_token.as_str()) {
        return Err(format!("只读模式禁止执行 {first_token} 语句"));
    }

    for token in &tokens {
        if FORBIDDEN_KEYWORDS.contains(&token.as_str()) {
            return Err(format!("只读模式检测到危险关键字：{token}"));
        }
    }

    for pair in tokens.windows(2) {
        if pair[0] == "FOR" && (pair[1] == "UPDATE" || pair[1] == "SHARE") {
            return Err("只读模式禁止使用行锁子句".to_string());
        }
    }

    Ok(normalized.to_string())
}

pub fn enforce_row_limit(requested_limit: usize, max_allowed_limit: usize) -> Result<usize, String> {
    if requested_limit == 0 || max_allowed_limit == 0 {
        return Err("查询行数上限必须大于零".to_string());
    }
    Ok(requested_limit.min(max_allowed_limit))
}

fn validate_identifier(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_' || character == '-')
    {
        return Err(format!("非法标识符：{name}"));
    }
    Ok(())
}

async fn connect_mysql_pool(
    instance: &MySqlInstance,
    database_override: Option<&str>,
) -> Result<sqlx::MySqlPool, String> {
    let mut options = MySqlConnectOptions::new()
        .host(&instance.host)
        .port(instance.port)
        .username(&instance.username)
        .password(&instance.password);
    let target_db = database_override
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            let trimmed = instance.default_database.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        });
    if let Some(database) = target_db {
        options = options.database(database);
    }
    MySqlPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(instance.connect_timeout.clamp(1, 30)))
        .connect_with(options)
        .await
        .map_err(|error| format!("连接 MySQL 实例失败：{error}"))
}

fn decode_row_to_json(row: &MySqlRow) -> (Vec<String>, Vec<Value>) {
    let mut columns = Vec::with_capacity(row.columns().len());
    let mut values = Vec::with_capacity(row.columns().len());
    for (index, column) in row.columns().iter().enumerate() {
        columns.push(column.name().to_string());
        let type_name = column.type_info().name();
        let value = if let Ok(v) = row.try_get::<Option<String>, _>(index) {
            v.map(Value::String).unwrap_or(Value::Null)
        } else if let Ok(v) = row.try_get::<Option<i64>, _>(index) {
            v.map(|num| json!(num)).unwrap_or(Value::Null)
        } else if let Ok(v) = row.try_get::<Option<u64>, _>(index) {
            v.map(|num| json!(num)).unwrap_or(Value::Null)
        } else if let Ok(v) = row.try_get::<Option<f64>, _>(index) {
            v.map(|num| json!(num)).unwrap_or(Value::Null)
        } else if let Ok(v) = row.try_get::<Option<Vec<u8>>, _>(index) {
            v.map(|bytes| Value::String(String::from_utf8_lossy(&bytes).to_string()))
                .unwrap_or(Value::Null)
        } else {
            json!(format!("<{type_name}>"))
        };
        values.push(value);
    }
    (columns, values)
}

async fn run_readonly_query(
    instance: &MySqlInstance,
    database: Option<&str>,
    sql: &str,
    max_rows: usize,
) -> Result<Value, String> {
    let safe_sql = validate_readonly_sql(sql)?;
    let limit = enforce_row_limit(max_rows, instance.max_rows.max(1))?;
    let started = Instant::now();
    let pool = connect_mysql_pool(instance, database).await?;
    let rows = sqlx::query(&safe_sql)
        .fetch_all(&pool)
        .await
        .map_err(|error| format!("执行只读 SQL 失败：{error}"))?;
    let truncated = rows.len() > limit;
    let mut columns = Vec::new();
    let mut result_rows = Vec::new();
    for (index, row) in rows.iter().take(limit).enumerate() {
        let (cols, vals) = decode_row_to_json(row);
        if index == 0 {
            columns = cols;
        }
        result_rows.push(Value::Array(vals));
    }
    Ok(json!({
        "database": database.unwrap_or(&instance.default_database),
        "columns": columns,
        "rows": result_rows,
        "row_count": result_rows.len(),
        "truncated": truncated,
        "max_rows": limit,
        "elapsed_ms": started.elapsed().as_millis() as u64
    }))
}

pub fn build_router(state: Arc<MySqlPluginState>) -> Router {
    Router::new()
        .route("/_internal/health", get(internal_health))
        .route(
            "/_internal/components/mysql_query_readonly/execute",
            post(internal_execute_component),
        )
        .route("/_internal/mcp/{tool_name}/call", post(internal_call_mcp))
        .route(
            "/_internal/services/{service_name}/call",
            post(internal_call_service),
        )
        .route(
            "/api/mysql/instances",
            get(list_instances).post(create_instance),
        )
        .route(
            "/api/mysql/instances/{instance_id}",
            get(get_instance)
                .patch(update_instance)
                .delete(delete_instance),
        )
        .route("/api/mysql/instances/{instance_id}/test", post(test_instance))
        .route(
            "/api/mysql/instances/{instance_id}/databases",
            get(list_databases),
        )
        .route(
            "/api/mysql/instances/{instance_id}/tables",
            get(list_tables),
        )
        .route(
            "/api/mysql/instances/{instance_id}/tables/{table_name}/columns",
            get(describe_table),
        )
        .route(
            "/api/mysql/instances/{instance_id}/query",
            post(query_instance),
        )
        .route(
            "/api/mysql/bindings",
            get(list_bindings).post(create_binding),
        )
        .route(
            "/api/mysql/bindings/{binding_id}",
            patch(update_binding).delete(delete_binding),
        )
        .route("/api/mysql/audit-logs", get(list_audit_logs))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

pub fn build_service(state: Arc<MySqlPluginState>) -> NormalizePath<Router> {
    NormalizePathLayer::trim_trailing_slash().layer(build_router(state))
}

async fn internal_health() -> Json<Value> {
    Json(json!({ "ok": true, "plugin_id": "mysql", "version": "0.3.0" }))
}

fn format_instance_public(instance: &MySqlInstance) -> Value {
    let mut value = serde_json::to_value(instance).unwrap();
    value["has_password"] = json!(!instance.password.is_empty());
    value
}

async fn list_instances(State(state): State<Arc<MySqlPluginState>>) -> Json<Value> {
    let mut items: Vec<MySqlInstance> = state
        .instances
        .iter()
        .map(|entry| entry.clone())
        .collect();
    items.sort_by_key(|item| item.id);
    let results: Vec<Value> = items.iter().map(format_instance_public).collect();
    Json(json!({ "results": results }))
}

#[derive(Deserialize)]
struct CreateInstancePayload {
    name: String,
    #[serde(default)]
    slug: String,
    #[serde(default)]
    environment: String,
    host: String,
    #[serde(default = "default_mysql_port")]
    port: u16,
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    default_database: String,
    #[serde(default = "default_charset")]
    charset: String,
    #[serde(default = "default_ssl_mode")]
    ssl_mode: String,
    #[serde(default = "default_connect_timeout")]
    connect_timeout: u64,
    #[serde(default = "default_read_timeout")]
    read_timeout: u64,
    #[serde(default = "default_max_rows")]
    max_rows: usize,
    #[serde(default)]
    is_default: bool,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    description: String,
}

fn default_mysql_port() -> u16 {
    3306
}

async fn create_instance(
    State(state): State<Arc<MySqlPluginState>>,
    Json(payload): Json<CreateInstancePayload>,
) -> Response {
    if payload.name.trim().is_empty() || payload.host.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "detail": "实例名称与主机地址不能为空" })),
        )
            .into_response();
    }
    let id = state.alloc_id();
    let slug = if payload.slug.trim().is_empty() {
        format!("mysql-{id}")
    } else {
        payload.slug.trim().to_string()
    };
    let now = Utc::now();
    let instance = MySqlInstance {
        id,
        name: payload.name,
        slug,
        environment: payload.environment,
        host: payload.host,
        port: payload.port,
        username: payload.username,
        password: payload.password,
        default_database: payload.default_database,
        charset: payload.charset,
        ssl_mode: payload.ssl_mode,
        connect_timeout: payload.connect_timeout,
        read_timeout: payload.read_timeout,
        max_rows: payload.max_rows.clamp(1, 5000),
        is_default: payload.is_default,
        enabled: payload.enabled,
        description: payload.description,
        last_version: None,
        last_latency_ms: None,
        last_checked_at: None,
        created_at: now,
        updated_at: now,
    };
    state.instances.insert(id, instance.clone());
    state.persist();
    (StatusCode::CREATED, Json(format_instance_public(&instance))).into_response()
}

async fn get_instance(
    State(state): State<Arc<MySqlPluginState>>,
    Path(instance_id): Path<i64>,
) -> Response {
    match state.instances.get(&instance_id) {
        Some(instance) => Json(format_instance_public(&instance)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "MySQL 实例不存在" })),
        )
            .into_response(),
    }
}

async fn update_instance(
    State(state): State<Arc<MySqlPluginState>>,
    Path(instance_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    let Some(mut entry) = state.instances.get_mut(&instance_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "MySQL 实例不存在" })),
        )
            .into_response();
    };
    if let Some(value) = payload.get("name").and_then(Value::as_str) {
        entry.name = value.to_string();
    }
    if let Some(value) = payload.get("host").and_then(Value::as_str) {
        entry.host = value.to_string();
    }
    if let Some(value) = payload.get("port").and_then(Value::as_u64) {
        entry.port = value as u16;
    }
    if let Some(value) = payload.get("username").and_then(Value::as_str) {
        entry.username = value.to_string();
    }
    if let Some(value) = payload.get("password").and_then(Value::as_str) {
        if !value.is_empty() {
            entry.password = value.to_string();
        }
    }
    if let Some(value) = payload.get("default_database").and_then(Value::as_str) {
        entry.default_database = value.to_string();
    }
    if let Some(value) = payload.get("enabled").and_then(Value::as_bool) {
        entry.enabled = value;
    }
    entry.updated_at = Utc::now();
    let result = format_instance_public(&entry);
    drop(entry);
    state.persist();
    Json(result).into_response()
}

async fn delete_instance(
    State(state): State<Arc<MySqlPluginState>>,
    Path(instance_id): Path<i64>,
) -> StatusCode {
    state.instances.remove(&instance_id);
    state.persist();
    StatusCode::NO_CONTENT
}

async fn test_instance(
    State(state): State<Arc<MySqlPluginState>>,
    Path(instance_id): Path<i64>,
) -> Response {
    let Some(instance) = state.instances.get(&instance_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "MySQL 实例不存在" })),
        )
            .into_response();
    };
    let started = Instant::now();
    match connect_mysql_pool(&instance, None).await {
        Ok(pool) => {
            let version: String = sqlx::query_scalar("SELECT VERSION()")
                .fetch_one(&pool)
                .await
                .unwrap_or_else(|_| "unknown".to_string());
            let latency_ms = started.elapsed().as_millis() as u64;
            if let Some(mut entry) = state.instances.get_mut(&instance_id) {
                entry.last_version = Some(version.clone());
                entry.last_latency_ms = Some(latency_ms);
                entry.last_checked_at = Some(Utc::now());
            }
            state.persist();
            Json(json!({
                "ok": true,
                "version": version,
                "latency_ms": latency_ms
            }))
            .into_response()
        }
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "ok": false, "detail": error })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct DatabaseQueryParams {
    database: Option<String>,
}

async fn list_databases(
    State(state): State<Arc<MySqlPluginState>>,
    Path(instance_id): Path<i64>,
) -> Response {
    let Some(instance) = state.instances.get(&instance_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "MySQL 实例不存在" })),
        )
            .into_response();
    };
    match run_readonly_query(&instance, None, "SHOW DATABASES", 200).await {
        Ok(result) => {
            let databases: Vec<String> = result["rows"]
                .as_array()
                .map(|rows| {
                    rows.iter()
                        .filter_map(|row| row.get(0).and_then(Value::as_str).map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            Json(json!({
                "instance": format_instance_public(&instance),
                "databases": databases
            }))
            .into_response()
        }
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "detail": error })),
        )
            .into_response(),
    }
}

async fn list_tables(
    State(state): State<Arc<MySqlPluginState>>,
    Path(instance_id): Path<i64>,
    Query(query): Query<DatabaseQueryParams>,
) -> Response {
    let Some(instance) = state.instances.get(&instance_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "MySQL 实例不存在" })),
        )
            .into_response();
    };
    let database = query
        .database
        .as_deref()
        .filter(|value| !value.is_empty())
        .unwrap_or(&instance.default_database);
    match run_readonly_query(&instance, Some(database), "SHOW TABLES", 500).await {
        Ok(result) => {
            let tables: Vec<String> = result["rows"]
                .as_array()
                .map(|rows| {
                    rows.iter()
                        .filter_map(|row| row.get(0).and_then(Value::as_str).map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            Json(json!({
                "instance": format_instance_public(&instance),
                "database": database,
                "tables": tables
            }))
            .into_response()
        }
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "detail": error })),
        )
            .into_response(),
    }
}

async fn describe_table(
    State(state): State<Arc<MySqlPluginState>>,
    Path((instance_id, table_name)): Path<(i64, String)>,
    Query(query): Query<DatabaseQueryParams>,
) -> Response {
    if let Err(error) = validate_identifier(&table_name) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "detail": error }))).into_response();
    }
    let Some(instance) = state.instances.get(&instance_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "MySQL 实例不存在" })),
        )
            .into_response();
    };
    let database = query
        .database
        .as_deref()
        .filter(|value| !value.is_empty())
        .unwrap_or(&instance.default_database);
    let sql = format!("DESCRIBE `{table_name}`");
    match run_readonly_query(&instance, Some(database), &sql, 500).await {
        Ok(result) => Json(json!({
            "instance": format_instance_public(&instance),
            "database": database,
            "table": table_name,
            "columns": result["rows"]
        }))
        .into_response(),
        Err(error) => (StatusCode::BAD_REQUEST, Json(json!({ "detail": error }))).into_response(),
    }
}

#[derive(Deserialize)]
struct QueryRequestPayload {
    #[serde(default)]
    database: String,
    sql: String,
    max_rows: Option<usize>,
    project_id: Option<String>,
}

async fn query_instance(
    State(state): State<Arc<MySqlPluginState>>,
    Path(instance_id): Path<i64>,
    Json(payload): Json<QueryRequestPayload>,
) -> Response {
    let Some(instance) = state.instances.get(&instance_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "MySQL 实例不存在" })),
        )
            .into_response();
    };
    if let Err(error) = validate_readonly_sql(&payload.sql) {
        state.record_audit(
            instance.id,
            instance.slug.clone(),
            payload.project_id,
            "console",
            &payload.database,
            "query",
            &payload.sql,
            0,
            0,
            false,
            error.clone(),
        );
        return (StatusCode::BAD_REQUEST, Json(json!({ "detail": error }))).into_response();
    }
    let max_rows = payload.max_rows.unwrap_or(instance.max_rows);
    let database = if payload.database.is_empty() {
        None
    } else {
        Some(payload.database.as_str())
    };
    match run_readonly_query(&instance, database, &payload.sql, max_rows).await {
        Ok(result) => {
            state.record_audit(
                instance.id,
                instance.slug.clone(),
                payload.project_id,
                "console",
                &payload.database,
                "query",
                &payload.sql,
                result["row_count"].as_u64().unwrap_or(0) as usize,
                result["elapsed_ms"].as_u64().unwrap_or(0),
                true,
                String::new(),
            );
            Json(result).into_response()
        }
        Err(error) => {
            state.record_audit(
                instance.id,
                instance.slug.clone(),
                payload.project_id,
                "console",
                &payload.database,
                "query",
                &payload.sql,
                0,
                0,
                false,
                error.clone(),
            );
            (StatusCode::BAD_REQUEST, Json(json!({ "detail": error }))).into_response()
        }
    }
}

async fn list_bindings(State(state): State<Arc<MySqlPluginState>>) -> Json<Value> {
    let items: Vec<MySqlProjectBinding> = state
        .bindings
        .iter()
        .map(|entry| entry.clone())
        .collect();
    Json(serde_json::to_value(items).unwrap())
}

#[derive(Deserialize)]
struct CreateBindingPayload {
    project: String,
    instance: i64,
    #[serde(default)]
    allowed_databases: Vec<String>,
    #[serde(default)]
    default_database: String,
    #[serde(default = "default_true")]
    allow_custom_sql: bool,
}

async fn create_binding(
    State(state): State<Arc<MySqlPluginState>>,
    Json(payload): Json<CreateBindingPayload>,
) -> (StatusCode, Json<Value>) {
    let id = state.alloc_id();
    let now = Utc::now();
    let binding = MySqlProjectBinding {
        id,
        project: payload.project,
        instance: payload.instance,
        allowed_databases: payload.allowed_databases,
        default_database: payload.default_database,
        allow_custom_sql: payload.allow_custom_sql,
        created_at: now,
        updated_at: now,
    };
    state.bindings.insert(id, binding.clone());
    state.persist();
    (StatusCode::CREATED, Json(serde_json::to_value(binding).unwrap()))
}

async fn update_binding(
    State(state): State<Arc<MySqlPluginState>>,
    Path(binding_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    let Some(mut entry) = state.bindings.get_mut(&binding_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "detail": "项目绑定记录不存在" })),
        )
            .into_response();
    };
    if let Some(default_database) = payload.get("default_database").and_then(Value::as_str) {
        entry.default_database = default_database.to_string();
    }
    if let Some(allow_custom_sql) = payload.get("allow_custom_sql").and_then(Value::as_bool) {
        entry.allow_custom_sql = allow_custom_sql;
    }
    entry.updated_at = Utc::now();
    let saved = entry.clone();
    drop(entry);
    state.persist();
    Json(serde_json::to_value(saved).unwrap()).into_response()
}

async fn delete_binding(
    State(state): State<Arc<MySqlPluginState>>,
    Path(binding_id): Path<i64>,
) -> StatusCode {
    state.bindings.remove(&binding_id);
    state.persist();
    StatusCode::NO_CONTENT
}

async fn list_audit_logs(State(state): State<Arc<MySqlPluginState>>) -> Json<Value> {
    let mut items: Vec<MySqlAuditLog> = state
        .audit_logs
        .iter()
        .map(|entry| entry.clone())
        .collect();
    items.sort_by(|left, right| right.id.cmp(&left.id));
    Json(json!({
        "count": items.len(),
        "next": null,
        "previous": null,
        "results": items
    }))
}

async fn internal_execute_component(
    State(state): State<Arc<MySqlPluginState>>,
    Json(body): Json<Value>,
) -> Response {
    let inputs = body.get("inputs").cloned().unwrap_or_else(|| json!({}));
    let sql = inputs.get("sql").and_then(Value::as_str).unwrap_or("");
    if let Err(error) = validate_readonly_sql(sql) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response();
    }
    let instance_id = inputs
        .get("instance_id")
        .and_then(|value| value.as_i64().or_else(|| value.as_str().and_then(|s| s.parse().ok())))
        .unwrap_or(0);
    let Some(instance) = state.instances.get(&instance_id).map(|entry| entry.clone()) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("未找到 MySQL 实例：{instance_id}") })),
        )
            .into_response();
    };
    let database = inputs.get("database").and_then(Value::as_str);
    let max_rows = inputs
        .get("max_rows")
        .and_then(Value::as_u64)
        .unwrap_or(200) as usize;
    match run_readonly_query(&instance, database, sql, max_rows).await {
        Ok(result) => Json(result).into_response(),
        Err(error) => (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response(),
    }
}

async fn internal_call_mcp(
    State(state): State<Arc<MySqlPluginState>>,
    Path(tool_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let arguments = body.get("arguments").cloned().unwrap_or_else(|| json!({}));
    match tool_name.as_str() {
        "mysql_list_instances" => list_instances(State(state)).await.into_response(),
        "mysql_query_readonly" => {
            internal_execute_component(State(state), Json(json!({ "inputs": arguments }))).await
        }
        "mysql_list_tables" => {
            let instance_id = arguments
                .get("instance_id")
                .and_then(|value| value.as_i64().or_else(|| value.as_str().and_then(|s| s.parse().ok())))
                .unwrap_or(0);
            let database = arguments
                .get("database")
                .and_then(Value::as_str)
                .map(str::to_string);
            list_tables(
                State(state),
                Path(instance_id),
                Query(DatabaseQueryParams { database }),
            )
            .await
        }
        "mysql_describe_table" => {
            let instance_id = arguments
                .get("instance_id")
                .and_then(|value| value.as_i64().or_else(|| value.as_str().and_then(|s| s.parse().ok())))
                .unwrap_or(0);
            let table_name = arguments
                .get("table_name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let database = arguments
                .get("database")
                .and_then(Value::as_str)
                .map(str::to_string);
            describe_table(
                State(state),
                Path((instance_id, table_name)),
                Query(DatabaseQueryParams { database }),
            )
            .await
        }
        other => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("未知 MySQL MCP 工具：{other}") })),
        )
            .into_response(),
    }
}

async fn internal_call_service(
    State(state): State<Arc<MySqlPluginState>>,
    Path(service_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let payload = body.get("payload").cloned().unwrap_or_else(|| json!({}));
    match (service_name.as_str(), method) {
        ("mysql.instances", "list_instances") => list_instances(State(state)).await.into_response(),
        ("mysql.query", "execute_readonly") => {
            internal_execute_component(State(state), Json(json!({ "inputs": payload }))).await
        }
        _ => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("未知服务调用：{service_name}.{method}") })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[test]
    fn validates_readonly_sql_and_blocks_mutations() {
        let query = validate_readonly_sql(
            "SELECT id, status FROM orders WHERE note = 'DROP TABLE; DELETE' LIMIT 20;",
        )
        .unwrap();
        assert!(query.starts_with("SELECT id"));
        assert!(validate_readonly_sql("DELETE FROM users WHERE id = 1").is_err());
        assert!(validate_readonly_sql("SELECT 1; DROP TABLE users").is_err());
        assert!(validate_readonly_sql("SELECT * FROM users FOR UPDATE").is_err());
        assert_eq!(enforce_row_limit(500, 200).unwrap(), 200);
    }

    #[tokio::test]
    async fn manages_instances_enforces_guard_and_records_audit_logs() {
        let state = Arc::new(MySqlPluginState::new(None));
        let service = build_service(state);

        let create_res = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/mysql/instances/")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "name": "主库只读实例",
                            "host": "127.0.0.1",
                            "port": 3306,
                            "username": "readonly",
                            "password": "secret"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_res.status(), StatusCode::CREATED);
        let created_bytes = axum::body::to_bytes(create_res.into_body(), usize::MAX)
            .await
            .unwrap();
        let created: Value = serde_json::from_slice(&created_bytes).unwrap();
        let instance_id = created["id"].as_i64().unwrap();
        assert_eq!(created["has_password"], json!(true));
        assert!(created.get("password").is_none());

        let rejected = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/mysql/instances/{instance_id}/query/"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "sql": "DROP TABLE users" }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);

        let audit_res = service
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/mysql/audit-logs/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let audit_bytes = axum::body::to_bytes(audit_res.into_body(), usize::MAX)
            .await
            .unwrap();
        let audit: Value = serde_json::from_slice(&audit_bytes).unwrap();
        assert_eq!(audit["count"], json!(1));
        assert_eq!(audit["results"][0]["succeeded"], json!(false));

        let mcp_res = service
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_internal/mcp/mysql_list_instances/call")
                    .header("content-type", "application/json")
                    .body(Body::from(json!({ "arguments": {} }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mcp_res.status(), StatusCode::OK);
    }
}
