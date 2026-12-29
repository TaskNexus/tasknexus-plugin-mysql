use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, patch, post},
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions, MySqlRow, MySqlSslMode};
use sqlx::{Column, PgPool, Row, TypeInfo};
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
    "SHUTDOWN",
    "FLUSH",
    "PURGE",
    "RESET",
    "KILL",
    "INTO",
];

const SYSTEM_DATABASES: &[&str] = &["information_schema", "performance_schema", "mysql", "sys"];
const MAX_ROWS_HARD_LIMIT: usize = 5000;

#[derive(Debug, Clone)]
pub struct MySqlInstanceRow {
    pub id: i64,
    pub name: String,
    pub slug: String,
    pub environment: String,
    pub host: String,
    pub port: i32,
    pub username: String,
    pub encrypted_password: String,
    pub default_database: String,
    pub charset: String,
    pub ssl_mode: String,
    pub connect_timeout: i32,
    pub read_timeout: i32,
    pub max_rows: i32,
    pub is_default: bool,
    pub enabled: bool,
    pub description: String,
    pub last_version: String,
    pub last_latency_ms: Option<i32>,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl MySqlInstanceRow {
    fn from_pg_row(row: &sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            slug: row.try_get("slug")?,
            environment: row.try_get("environment")?,
            host: row.try_get("host")?,
            port: row.try_get("port")?,
            username: row.try_get("username")?,
            encrypted_password: row.try_get("encrypted_password")?,
            default_database: row.try_get("default_database")?,
            charset: row.try_get("charset")?,
            ssl_mode: row.try_get("ssl_mode")?,
            connect_timeout: row.try_get("connect_timeout")?,
            read_timeout: row.try_get("read_timeout")?,
            max_rows: row.try_get("max_rows")?,
            is_default: row.try_get("is_default")?,
            enabled: row.try_get("enabled")?,
            description: row.try_get("description")?,
            last_version: row.try_get("last_version")?,
            last_latency_ms: row.try_get("last_latency_ms")?,
            last_checked_at: row.try_get("last_checked_at")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }

    pub fn to_api_json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "slug": self.slug,
            "environment": self.environment,
            "host": self.host,
            "port": self.port,
            "username": self.username,
            "has_password": !self.encrypted_password.is_empty(),
            "default_database": self.default_database,
            "charset": self.charset,
            "ssl_mode": self.ssl_mode,
            "connect_timeout": self.connect_timeout,
            "read_timeout": self.read_timeout,
            "max_rows": self.max_rows,
            "is_default": self.is_default,
            "enabled": self.enabled,
            "description": self.description,
            "last_version": self.last_version,
            "last_latency_ms": self.last_latency_ms,
            "last_checked_at": self.last_checked_at,
            "created_at": self.created_at,
            "updated_at": self.updated_at
        })
    }

    pub fn to_summary_json(&self, default_database_override: &str) -> Value {
        let default_database = if default_database_override.is_empty() {
            self.default_database.as_str()
        } else {
            default_database_override
        };
        json!({
            "id": self.id,
            "name": self.name,
            "slug": self.slug,
            "environment": self.environment,
            "host": self.host,
            "port": self.port,
            "default_database": default_database,
            "last_version": self.last_version,
            "is_default": self.is_default
        })
    }
}

#[derive(Debug, Clone)]
struct MySqlBindingRow {
    id: i64,
    project_id: i64,
    project_name: String,
    instance_id: i64,
    instance_name: String,
    instance_slug: String,
    allowed_databases: Vec<String>,
    default_database: String,
    allow_custom_sql: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl MySqlBindingRow {
    fn from_pg_row(row: &sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
        let raw_allowed: Value = row.try_get("allowed_databases")?;
        let allowed_databases = raw_allowed
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|item| item.trim().to_string())
                    .filter(|item| !item.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            id: row.try_get("id")?,
            project_id: row.try_get("project_id")?,
            project_name: row.try_get("project_name")?,
            instance_id: row.try_get("instance_id")?,
            instance_name: row.try_get("instance_name")?,
            instance_slug: row.try_get("instance_slug")?,
            allowed_databases,
            default_database: row.try_get("default_database")?,
            allow_custom_sql: row.try_get("allow_custom_sql")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }

    fn to_api_json(&self) -> Value {
        json!({
            "id": self.id,
            "project": self.project_id,
            "project_name": self.project_name,
            "instance": self.instance_id,
            "instance_name": self.instance_name,
            "instance_slug": self.instance_slug,
            "allowed_databases": self.allowed_databases,
            "default_database": self.default_database,
            "allow_custom_sql": self.allow_custom_sql,
            "created_at": self.created_at,
            "updated_at": self.updated_at
        })
    }
}

pub struct MySqlPluginState {
    pub pool: PgPool,
    pub host_url: String,
    pub internal_token: String,
    pub http_client: reqwest::Client,
}

impl MySqlPluginState {
    pub fn new(pool: PgPool, host_url: String, internal_token: String) -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            pool,
            host_url: host_url.trim_end_matches('/').to_string(),
            internal_token,
            http_client,
        }
    }

    async fn encrypt_secret(&self, plaintext: &str) -> Result<String, (StatusCode, String)> {
        if plaintext.is_empty() {
            return Ok(String::new());
        }
        if self.host_url.is_empty() {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "未配置宿主服务地址 TASKNEXUS_HOST_URL，无法加密密码".to_string(),
            ));
        }
        let endpoint = format!("{}/_internal/host/crypto/encrypt", self.host_url);
        let mut request = self
            .http_client
            .post(&endpoint)
            .json(&json!({ "plaintext": plaintext }));
        if !self.internal_token.trim().is_empty() {
            request = request.header("x-tasknexus-plugin-token", self.internal_token.trim());
        }
        let response = request.send().await.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("调用宿主加密接口失败：{error}"),
            )
        })?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err((
                StatusCode::BAD_GATEWAY,
                format!("宿主加密接口返回异常（HTTP {status}）：{body}"),
            ));
        }
        let body: Value = response.json().await.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("解析宿主加密响应失败：{error}"),
            )
        })?;
        body.get("ciphertext")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                (
                    StatusCode::BAD_GATEWAY,
                    "宿主加密接口响应缺少 ciphertext 字段".to_string(),
                )
            })
    }

    async fn decrypt_secret(&self, ciphertext: &str) -> Result<String, (StatusCode, String)> {
        if ciphertext.is_empty() {
            return Ok(String::new());
        }
        if self.host_url.is_empty() {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "未配置宿主服务地址 TASKNEXUS_HOST_URL，无法解密密码".to_string(),
            ));
        }
        let endpoint = format!("{}/_internal/host/crypto/decrypt", self.host_url);
        let mut request = self
            .http_client
            .post(&endpoint)
            .json(&json!({ "ciphertext": ciphertext }));
        if !self.internal_token.trim().is_empty() {
            request = request.header("x-tasknexus-plugin-token", self.internal_token.trim());
        }
        let response = request.send().await.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("调用宿主解密接口失败：{error}"),
            )
        })?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err((
                StatusCode::BAD_GATEWAY,
                format!("宿主解密接口返回异常（HTTP {status}）：{body}"),
            ));
        }
        let body: Value = response.json().await.map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("解析宿主解密响应失败：{error}"),
            )
        })?;
        body.get("plaintext")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                (
                    StatusCode::BAD_GATEWAY,
                    "宿主解密接口响应缺少 plaintext 字段".to_string(),
                )
            })
    }

    async fn record_audit(
        &self,
        instance: Option<&MySqlInstanceRow>,
        project_id: Option<i64>,
        operator_id: Option<i64>,
        source: &str,
        database_name: &str,
        action: &str,
        sql_preview: &str,
        row_count: i32,
        elapsed_ms: i32,
        succeeded: bool,
        error_message: &str,
    ) {
        let instance_id = instance.map(|item| item.id);
        let instance_slug = instance.map(|item| item.slug.as_str()).unwrap_or("");
        let truncated_sql: String = sql_preview.chars().take(2000).collect();
        let truncated_error: String = error_message.chars().take(2000).collect();
        let _ = sqlx::query(
            "INSERT INTO public.mysql_mysqlauditlog
             (instance_id, instance_slug, project_id, operator_id, source, database_name,
              action, sql_preview, row_count, elapsed_ms, succeeded, error_message, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NOW())",
        )
        .bind(instance_id)
        .bind(instance_slug)
        .bind(project_id)
        .bind(operator_id)
        .bind(source)
        .bind(database_name)
        .bind(action)
        .bind(&truncated_sql)
        .bind(row_count.max(0))
        .bind(elapsed_ms.max(0))
        .bind(succeeded)
        .bind(&truncated_error)
        .execute(&self.pool)
        .await;
    }
}

fn error_response(status: StatusCode, message: impl Into<String>) -> Response {
    let text = message.into();
    (status, Json(json!({ "detail": text, "error": text }))).into_response()
}

fn caller_user_id(headers: &HeaderMap) -> Option<i64> {
    headers
        .get("x-tasknexus-user-id")
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.trim().parse::<i64>().ok())
}

fn is_platform_owner(headers: &HeaderMap) -> bool {
    let role = headers
        .get("x-tasknexus-role")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    matches!(role.as_str(), "OWNER" | "SUPER_ADMIN")
}

pub fn matches_glob(pattern: &str, candidate: &str) -> bool {
    let pattern_chars: Vec<char> = pattern.chars().collect();
    let candidate_chars: Vec<char> = candidate.chars().collect();
    let mut pattern_index = 0usize;
    let mut candidate_index = 0usize;
    let mut star_index: Option<usize> = None;
    let mut match_index = 0usize;

    while candidate_index < candidate_chars.len() {
        if pattern_index < pattern_chars.len()
            && (pattern_chars[pattern_index] == '?'
                || pattern_chars[pattern_index] == candidate_chars[candidate_index])
        {
            pattern_index += 1;
            candidate_index += 1;
        } else if pattern_index < pattern_chars.len() && pattern_chars[pattern_index] == '*' {
            star_index = Some(pattern_index);
            match_index = candidate_index;
            pattern_index += 1;
        } else if let Some(saved_star) = star_index {
            pattern_index = saved_star + 1;
            match_index += 1;
            candidate_index = match_index;
        } else {
            return false;
        }
    }
    while pattern_index < pattern_chars.len() && pattern_chars[pattern_index] == '*' {
        pattern_index += 1;
    }
    pattern_index == pattern_chars.len()
}

fn strip_quoted_literals(sql: &str) -> Result<String, String> {
    let mut output = String::with_capacity(sql.len());
    let mut chars = sql.chars().peekable();
    let mut in_single_quote = false;
    let mut in_double_quote = false;
    let mut in_backtick = false;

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
        if in_backtick {
            if character == '`' {
                if chars.peek() == Some(&'`') {
                    chars.next();
                } else {
                    in_backtick = false;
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
        if character == '`' {
            in_backtick = true;
            continue;
        }
        output.push(character);
    }

    if in_single_quote || in_double_quote || in_backtick {
        return Err("SQL 字符串或标识符引号未闭合".to_string());
    }
    Ok(output)
}

pub fn validate_readonly_sql(raw_sql: &str) -> Result<String, String> {
    let trimmed = raw_sql.trim();
    if trimmed.is_empty() {
        return Err("SQL 语句不能为空".to_string());
    }
    let normalized = trimmed.trim_end_matches(';').trim();
    if normalized.is_empty() {
        return Err("SQL 语句不能为空".to_string());
    }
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
    if first_token == "WITH" && !tokens.iter().skip(1).any(|token| token == "SELECT") {
        return Err("WITH 语句必须包含 SELECT 查询主体".to_string());
    }

    Ok(normalized.to_string())
}

pub fn enforce_row_limit(requested_limit: usize, max_allowed_limit: usize) -> Result<usize, String> {
    if requested_limit == 0 || max_allowed_limit == 0 {
        return Err("查询行数上限必须大于零".to_string());
    }
    Ok(requested_limit.min(max_allowed_limit).min(MAX_ROWS_HARD_LIMIT))
}

fn validate_identifier(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 128
        || !name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '$')
        })
    {
        return Err(format!("非法标识符：{name}"));
    }
    Ok(())
}

async fn fetch_instance_by_id(
    pool: &PgPool,
    instance_id: i64,
) -> Result<MySqlInstanceRow, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT id::bigint AS id, name, slug, environment, host, port, username,
                encrypted_password, default_database, charset, ssl_mode, connect_timeout,
                read_timeout, max_rows, is_default, enabled, description, last_version,
                last_latency_ms, last_checked_at, created_at, updated_at
         FROM public.mysql_mysqlinstance
         WHERE id = $1",
    )
    .bind(instance_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, format!("查询 MySQL 实例失败：{error}")))?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "指定的 MySQL 实例不存在。".to_string()))?;
    MySqlInstanceRow::from_pg_row(&row).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("解析 MySQL 实例记录失败：{error}"),
        )
    })
}

async fn fetch_instance_by_reference(
    pool: &PgPool,
    reference: &Value,
) -> Result<MySqlInstanceRow, (StatusCode, String)> {
    if let Some(instance_id) = reference
        .as_i64()
        .or_else(|| reference.as_str().and_then(|text| text.trim().parse::<i64>().ok()))
    {
        return fetch_instance_by_id(pool, instance_id).await;
    }
    let slug = reference.as_str().unwrap_or("").trim();
    if slug.is_empty() {
        let row = sqlx::query(
            "SELECT id::bigint AS id, name, slug, environment, host, port, username,
                    encrypted_password, default_database, charset, ssl_mode, connect_timeout,
                    read_timeout, max_rows, is_default, enabled, description, last_version,
                    last_latency_ms, last_checked_at, created_at, updated_at
             FROM public.mysql_mysqlinstance
             WHERE enabled = TRUE
             ORDER BY is_default DESC, id ASC
             LIMIT 1",
        )
        .fetch_optional(pool)
        .await
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, format!("查询默认 MySQL 实例失败：{error}")))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "未找到可用的 MySQL 实例。".to_string()))?;
        return MySqlInstanceRow::from_pg_row(&row).map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("解析 MySQL 实例记录失败：{error}"),
            )
        });
    }
    let row = sqlx::query(
        "SELECT id::bigint AS id, name, slug, environment, host, port, username,
                encrypted_password, default_database, charset, ssl_mode, connect_timeout,
                read_timeout, max_rows, is_default, enabled, description, last_version,
                last_latency_ms, last_checked_at, created_at, updated_at
         FROM public.mysql_mysqlinstance
         WHERE slug = $1 AND enabled = TRUE
         LIMIT 1",
    )
    .bind(slug)
    .fetch_optional(pool)
    .await
    .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, format!("查询 MySQL 实例失败：{error}")))?
    .ok_or_else(|| (StatusCode::NOT_FOUND, format!("未找到已启用的 MySQL 实例：{slug}")))?;
    MySqlInstanceRow::from_pg_row(&row).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("解析 MySQL 实例记录失败：{error}"),
        )
    })
}

async fn fetch_binding_by_id(
    pool: &PgPool,
    binding_id: i64,
) -> Result<MySqlBindingRow, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT b.id::bigint AS id,
                b.project_id::bigint AS project_id,
                COALESCE(p.name, '') AS project_name,
                b.instance_id::bigint AS instance_id,
                COALESCE(i.name, '') AS instance_name,
                COALESCE(i.slug, '') AS instance_slug,
                b.allowed_databases,
                b.default_database,
                b.allow_custom_sql,
                b.created_at,
                b.updated_at
         FROM public.mysql_mysqlprojectbinding b
         LEFT JOIN public.projects_project p ON p.id = b.project_id
         LEFT JOIN public.mysql_mysqlinstance i ON i.id = b.instance_id
         WHERE b.id = $1",
    )
    .bind(binding_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, format!("查询项目绑定失败：{error}")))?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "指定的项目数据库授权绑定不存在。".to_string()))?;
    MySqlBindingRow::from_pg_row(&row).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("解析项目绑定失败：{error}"),
        )
    })
}

async fn fetch_binding_for_project_instance(
    pool: &PgPool,
    project_id: i64,
    instance_id: i64,
) -> Result<Option<MySqlBindingRow>, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT b.id::bigint AS id,
                b.project_id::bigint AS project_id,
                COALESCE(p.name, '') AS project_name,
                b.instance_id::bigint AS instance_id,
                COALESCE(i.name, '') AS instance_name,
                COALESCE(i.slug, '') AS instance_slug,
                b.allowed_databases,
                b.default_database,
                b.allow_custom_sql,
                b.created_at,
                b.updated_at
         FROM public.mysql_mysqlprojectbinding b
         LEFT JOIN public.projects_project p ON p.id = b.project_id
         LEFT JOIN public.mysql_mysqlinstance i ON i.id = b.instance_id
         WHERE b.project_id = $1 AND b.instance_id = $2
         LIMIT 1",
    )
    .bind(project_id)
    .bind(instance_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, format!("查询项目绑定失败：{error}")))?;
    match row {
        Some(record) => MySqlBindingRow::from_pg_row(&record)
            .map(Some)
            .map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("解析项目绑定失败：{error}"),
                )
            }),
        None => Ok(None),
    }
}

async fn resolve_effective_database(
    pool: &PgPool,
    instance: &MySqlInstanceRow,
    project_id: Option<i64>,
    requested_database: Option<&str>,
) -> Result<String, (StatusCode, String)> {
    let requested = requested_database.unwrap_or("").trim();
    if !requested.is_empty() {
        return Ok(requested.to_string());
    }
    if let Some(pid) = project_id {
        if let Some(binding) = fetch_binding_for_project_instance(pool, pid, instance.id).await? {
            if !binding.default_database.trim().is_empty() {
                return Ok(binding.default_database.trim().to_string());
            }
            if let Some(first) = binding.allowed_databases.first() {
                if !first.contains('*') && !first.contains('?') {
                    return Ok(first.clone());
                }
            }
        }
    }
    Ok(instance.default_database.trim().to_string())
}

async fn assert_database_allowed(
    pool: &PgPool,
    headers: &HeaderMap,
    instance: &MySqlInstanceRow,
    database: &str,
    project_id: Option<i64>,
    require_custom_sql: bool,
) -> Result<(), (StatusCode, String)> {
    if !instance.enabled {
        return Err((StatusCode::FORBIDDEN, "目标 MySQL 实例已停用。".to_string()));
    }
    if is_platform_owner(headers) {
        return Ok(());
    }
    let Some(pid) = project_id else {
        return Ok(());
    };
    let binding = fetch_binding_for_project_instance(pool, pid, instance.id)
        .await?
        .ok_or_else(|| {
            (
                StatusCode::FORBIDDEN,
                "当前项目未获得该 MySQL 实例的访问授权。".to_string(),
            )
        })?;
    if require_custom_sql && !binding.allow_custom_sql {
        return Err((
            StatusCode::FORBIDDEN,
            "当前项目绑定未开启自定义 SQL 查询权限。".to_string(),
        ));
    }
    if !database.is_empty() && !binding.allowed_databases.is_empty() {
        let matched = binding
            .allowed_databases
            .iter()
            .any(|pattern| matches_glob(pattern, database));
        if !matched {
            return Err((
                StatusCode::FORBIDDEN,
                format!("当前项目无权访问数据库：{database}"),
            ));
        }
    }
    Ok(())
}

async fn connect_mysql_pool(
    state: &MySqlPluginState,
    instance: &MySqlInstanceRow,
    database_override: Option<&str>,
) -> Result<sqlx::MySqlPool, (StatusCode, String)> {
    let password = state.decrypt_secret(&instance.encrypted_password).await?;
    let ssl_mode = match instance.ssl_mode.as_str() {
        "required" => MySqlSslMode::Required,
        "preferred" => MySqlSslMode::Preferred,
        _ => MySqlSslMode::Disabled,
    };
    let mut options = MySqlConnectOptions::new()
        .host(instance.host.trim())
        .port(instance.port.clamp(1, 65535) as u16)
        .username(instance.username.trim())
        .password(&password)
        .ssl_mode(ssl_mode);
    let target_database = database_override
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            let trimmed = instance.default_database.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        });
    if let Some(database) = target_database {
        options = options.database(database);
    }
    let timeout_seconds = instance.connect_timeout.clamp(1, 30) as u64;
    let pool = MySqlPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(timeout_seconds))
        .connect_with(options)
        .await
        .map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("连接 MySQL 实例 {} 失败：{error}", instance.name),
            )
        })?;
    let _ = sqlx::query("SET SESSION TRANSACTION READ ONLY")
        .execute(&pool)
        .await;
    Ok(pool)
}

fn decode_row_to_object(row: &MySqlRow) -> (Vec<String>, Value) {
    let mut columns = Vec::with_capacity(row.columns().len());
    let mut object = Map::with_capacity(row.columns().len());
    for (index, column) in row.columns().iter().enumerate() {
        let column_name = column.name().to_string();
        let type_name = column.type_info().name();
        let value = if let Ok(v) = row.try_get::<Option<String>, _>(index) {
            v.map(Value::String).unwrap_or(Value::Null)
        } else if let Ok(v) = row.try_get::<Option<i64>, _>(index) {
            v.map(|number| json!(number)).unwrap_or(Value::Null)
        } else if let Ok(v) = row.try_get::<Option<u64>, _>(index) {
            v.map(|number| json!(number)).unwrap_or(Value::Null)
        } else if let Ok(v) = row.try_get::<Option<f64>, _>(index) {
            v.map(|number| json!(number)).unwrap_or(Value::Null)
        } else if let Ok(v) = row.try_get::<Option<bool>, _>(index) {
            v.map(Value::Bool).unwrap_or(Value::Null)
        } else if let Ok(v) = row.try_get::<Option<DateTime<Utc>>, _>(index) {
            v.map(|timestamp| Value::String(timestamp.to_rfc3339()))
                .unwrap_or(Value::Null)
        } else if let Ok(v) = row.try_get::<Option<Vec<u8>>, _>(index) {
            v.map(|bytes| Value::String(String::from_utf8_lossy(&bytes).to_string()))
                .unwrap_or(Value::Null)
        } else {
            json!(format!("<{type_name}>"))
        };
        columns.push(column_name.clone());
        object.insert(column_name, value);
    }
    (columns, Value::Object(object))
}

async fn execute_readonly_query(
    state: &MySqlPluginState,
    instance: &MySqlInstanceRow,
    database: Option<&str>,
    sql: &str,
    max_rows: Option<usize>,
) -> Result<Value, (StatusCode, String)> {
    let safe_sql = validate_readonly_sql(sql).map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let target_database = database
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| instance.default_database.trim());
    if !target_database.is_empty() {
        validate_identifier(target_database)
            .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    }
    let default_limit = instance.max_rows.max(1) as usize;
    let limit = enforce_row_limit(max_rows.unwrap_or(default_limit), MAX_ROWS_HARD_LIMIT)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
    let started = Instant::now();
    let mysql_pool = connect_mysql_pool(state, instance, Some(target_database)).await?;
    let rows = sqlx::query(&safe_sql)
        .fetch_all(&mysql_pool)
        .await
        .map_err(|error| (StatusCode::BAD_REQUEST, format!("执行只读 SQL 失败：{error}")))?;
    let truncated = rows.len() > limit;
    let mut columns = Vec::new();
    let mut result_rows = Vec::with_capacity(rows.len().min(limit));
    for (index, row) in rows.iter().take(limit).enumerate() {
        let (row_columns, row_object) = decode_row_to_object(row);
        if index == 0 {
            columns = row_columns;
        }
        result_rows.push(row_object);
    }
    let elapsed_ms = started.elapsed().as_millis() as i64;
    Ok(json!({
        "database": target_database,
        "columns": columns,
        "rows": result_rows,
        "row_count": result_rows.len(),
        "truncated": truncated,
        "max_rows": limit,
        "elapsed_ms": elapsed_ms
    }))
}

pub fn build_router(state: Arc<MySqlPluginState>) -> Router {
    Router::new()
        .route("/_internal/health", get(internal_health))
        .route("/_internal/manifest", get(internal_manifest))
        .route("/_internal/hooks/{hook_name}", post(internal_hook))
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
                .put(update_instance)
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
    Json(json!({
        "ok": true,
        "plugin_id": "mysql",
        "version": env!("CARGO_PKG_VERSION")
    }))
}

async fn internal_manifest() -> Json<Value> {
    let manifest: Value = serde_json::from_str(include_str!("../plugin.json"))
        .unwrap_or_else(|_| json!({ "id": "mysql" }));
    Json(manifest)
}

async fn internal_hook() -> Json<Value> {
    Json(json!({ "ok": true }))
}

#[derive(Deserialize, Default)]
struct InstanceListQuery {
    project_id: Option<i64>,
    enabled_only: Option<String>,
}

async fn list_instances(
    State(state): State<Arc<MySqlPluginState>>,
    headers: HeaderMap,
    Query(query): Query<InstanceListQuery>,
) -> Response {
    let enabled_only = matches!(
        query.enabled_only.as_deref().unwrap_or("").to_ascii_lowercase().as_str(),
        "1" | "true" | "yes"
    );
    let rows = if let (Some(project_id), false) = (query.project_id, is_platform_owner(&headers)) {
        sqlx::query(
            "SELECT i.id::bigint AS id, i.name, i.slug, i.environment, i.host, i.port, i.username,
                    i.encrypted_password, i.default_database, i.charset, i.ssl_mode,
                    i.connect_timeout, i.read_timeout, i.max_rows, i.is_default, i.enabled,
                    i.description, i.last_version, i.last_latency_ms, i.last_checked_at,
                    i.created_at, i.updated_at
             FROM public.mysql_mysqlinstance i
             INNER JOIN public.mysql_mysqlprojectbinding b ON b.instance_id = i.id
             WHERE b.project_id = $1 AND i.enabled = TRUE
             ORDER BY i.is_default DESC, i.name ASC, i.id ASC",
        )
        .bind(project_id)
        .fetch_all(&state.pool)
        .await
    } else if enabled_only {
        sqlx::query(
            "SELECT id::bigint AS id, name, slug, environment, host, port, username,
                    encrypted_password, default_database, charset, ssl_mode, connect_timeout,
                    read_timeout, max_rows, is_default, enabled, description, last_version,
                    last_latency_ms, last_checked_at, created_at, updated_at
             FROM public.mysql_mysqlinstance
             WHERE enabled = TRUE
             ORDER BY is_default DESC, name ASC, id ASC",
        )
        .fetch_all(&state.pool)
        .await
    } else {
        sqlx::query(
            "SELECT id::bigint AS id, name, slug, environment, host, port, username,
                    encrypted_password, default_database, charset, ssl_mode, connect_timeout,
                    read_timeout, max_rows, is_default, enabled, description, last_version,
                    last_latency_ms, last_checked_at, created_at, updated_at
             FROM public.mysql_mysqlinstance
             ORDER BY is_default DESC, name ASC, id ASC",
        )
        .fetch_all(&state.pool)
        .await
    };
    let rows = match rows {
        Ok(items) => items,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询 MySQL 实例列表失败：{error}"),
            );
        }
    };
    let mut results = Vec::with_capacity(rows.len());
    for row in rows {
        match MySqlInstanceRow::from_pg_row(&row) {
            Ok(instance) => results.push(instance.to_api_json()),
            Err(error) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("解析 MySQL 实例列表失败：{error}"),
                );
            }
        }
    }
    Json(json!({ "results": results })).into_response()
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
    port: i32,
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
    connect_timeout: i32,
    #[serde(default = "default_read_timeout")]
    read_timeout: i32,
    #[serde(default = "default_max_rows")]
    max_rows: i32,
    #[serde(default)]
    is_default: bool,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    description: String,
}

fn default_mysql_port() -> i32 {
    3306
}

fn default_charset() -> String {
    "utf8mb4".to_string()
}

fn default_ssl_mode() -> String {
    "disabled".to_string()
}

fn default_connect_timeout() -> i32 {
    5
}

fn default_read_timeout() -> i32 {
    15
}

fn default_max_rows() -> i32 {
    500
}

fn default_true() -> bool {
    true
}

async fn create_instance(
    State(state): State<Arc<MySqlPluginState>>,
    headers: HeaderMap,
    Json(payload): Json<CreateInstancePayload>,
) -> Response {
    if payload.name.trim().is_empty() || payload.host.trim().is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "实例名称与主机地址不能为空。");
    }
    if !(1..=65535).contains(&payload.port) {
        return error_response(StatusCode::BAD_REQUEST, "端口号必须在 1 到 65535 之间。");
    }
    if !(1..=5000).contains(&payload.max_rows) {
        return error_response(StatusCode::BAD_REQUEST, "最大返回行数必须在 1 到 5000 之间。");
    }
    let slug = if payload.slug.trim().is_empty() {
        format!("mysql-{}", uuid::Uuid::now_v7().simple())
    } else {
        payload.slug.trim().to_string()
    };
    let encrypted_password = match state.encrypt_secret(&payload.password).await {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let row = match sqlx::query(
        "INSERT INTO public.mysql_mysqlinstance
         (name, slug, environment, host, port, username, encrypted_password, default_database,
          charset, ssl_mode, connect_timeout, read_timeout, max_rows, is_default, enabled,
          description, last_version, last_latency_ms, last_checked_at, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, '', NULL, NULL, NOW(), NOW())
         RETURNING id::bigint AS id, name, slug, environment, host, port, username,
                   encrypted_password, default_database, charset, ssl_mode, connect_timeout,
                   read_timeout, max_rows, is_default, enabled, description, last_version,
                   last_latency_ms, last_checked_at, created_at, updated_at",
    )
    .bind(payload.name.trim())
    .bind(&slug)
    .bind(payload.environment.trim())
    .bind(payload.host.trim())
    .bind(payload.port)
    .bind(payload.username.trim())
    .bind(&encrypted_password)
    .bind(payload.default_database.trim())
    .bind(payload.charset.trim())
    .bind(payload.ssl_mode.trim())
    .bind(payload.connect_timeout)
    .bind(payload.read_timeout)
    .bind(payload.max_rows)
    .bind(payload.is_default)
    .bind(payload.enabled)
    .bind(&payload.description)
    .fetch_one(&state.pool)
    .await
    {
        Ok(record) => record,
        Err(error) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("创建 MySQL 实例失败：{error}"),
            );
        }
    };
    let instance = match MySqlInstanceRow::from_pg_row(&row) {
        Ok(record) => record,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("解析新建 MySQL 实例失败：{error}"),
            );
        }
    };
    if instance.is_default {
        let _ = sqlx::query(
            "UPDATE public.mysql_mysqlinstance SET is_default = FALSE WHERE is_default = TRUE AND id <> $1",
        )
        .bind(instance.id)
        .execute(&state.pool)
        .await;
    }
    state
        .record_audit(
            Some(&instance),
            None,
            caller_user_id(&headers),
            "console",
            &instance.default_database,
            "instance.create",
            "",
            0,
            0,
            true,
            "",
        )
        .await;
    (StatusCode::CREATED, Json(instance.to_api_json())).into_response()
}

async fn get_instance(
    State(state): State<Arc<MySqlPluginState>>,
    headers: HeaderMap,
    Path(instance_id): Path<i64>,
    Query(query): Query<InstanceListQuery>,
) -> Response {
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        assert_database_allowed(&state.pool, &headers, &instance, "", query.project_id, false).await
    {
        return error_response(status, message);
    }
    Json(instance.to_api_json()).into_response()
}

async fn update_instance(
    State(state): State<Arc<MySqlPluginState>>,
    headers: HeaderMap,
    Path(instance_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    let existing = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let name = payload
        .get("name")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.name);
    let slug = payload
        .get("slug")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.slug);
    let environment = payload
        .get("environment")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.environment);
    let host = payload
        .get("host")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.host);
    let port = payload
        .get("port")
        .and_then(Value::as_i64)
        .map(|value| value as i32)
        .unwrap_or(existing.port);
    if !(1..=65535).contains(&port) {
        return error_response(StatusCode::BAD_REQUEST, "端口号必须在 1 到 65535 之间。");
    }
    let username = payload
        .get("username")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.username);
    let encrypted_password = match payload.get("password").and_then(Value::as_str) {
        Some(raw_password) if !raw_password.is_empty() => {
            match state.encrypt_secret(raw_password).await {
                Ok(value) => value,
                Err((status, message)) => return error_response(status, message),
            }
        }
        _ => existing.encrypted_password,
    };
    let default_database = payload
        .get("default_database")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.default_database);
    let charset = payload
        .get("charset")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.charset);
    let ssl_mode = payload
        .get("ssl_mode")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.ssl_mode);
    let connect_timeout = payload
        .get("connect_timeout")
        .and_then(Value::as_i64)
        .map(|value| value as i32)
        .unwrap_or(existing.connect_timeout);
    let read_timeout = payload
        .get("read_timeout")
        .and_then(Value::as_i64)
        .map(|value| value as i32)
        .unwrap_or(existing.read_timeout);
    let max_rows = payload
        .get("max_rows")
        .and_then(Value::as_i64)
        .map(|value| value as i32)
        .unwrap_or(existing.max_rows);
    if !(1..=5000).contains(&max_rows) {
        return error_response(StatusCode::BAD_REQUEST, "最大返回行数必须在 1 到 5000 之间。");
    }
    let is_default = payload
        .get("is_default")
        .and_then(Value::as_bool)
        .unwrap_or(existing.is_default);
    let enabled = payload
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(existing.enabled);
    let description = payload
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or(existing.description);

    let row = match sqlx::query(
        "UPDATE public.mysql_mysqlinstance
         SET name = $2, slug = $3, environment = $4, host = $5, port = $6, username = $7,
             encrypted_password = $8, default_database = $9, charset = $10, ssl_mode = $11,
             connect_timeout = $12, read_timeout = $13, max_rows = $14, is_default = $15,
             enabled = $16, description = $17, updated_at = NOW()
         WHERE id = $1
         RETURNING id::bigint AS id, name, slug, environment, host, port, username,
                   encrypted_password, default_database, charset, ssl_mode, connect_timeout,
                   read_timeout, max_rows, is_default, enabled, description, last_version,
                   last_latency_ms, last_checked_at, created_at, updated_at",
    )
    .bind(instance_id)
    .bind(&name)
    .bind(&slug)
    .bind(&environment)
    .bind(&host)
    .bind(port)
    .bind(&username)
    .bind(&encrypted_password)
    .bind(&default_database)
    .bind(&charset)
    .bind(&ssl_mode)
    .bind(connect_timeout)
    .bind(read_timeout)
    .bind(max_rows)
    .bind(is_default)
    .bind(enabled)
    .bind(&description)
    .fetch_one(&state.pool)
    .await
    {
        Ok(record) => record,
        Err(error) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("更新 MySQL 实例失败：{error}"),
            );
        }
    };
    let updated = match MySqlInstanceRow::from_pg_row(&row) {
        Ok(record) => record,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("解析更新后的 MySQL 实例失败：{error}"),
            );
        }
    };
    if updated.is_default {
        let _ = sqlx::query(
            "UPDATE public.mysql_mysqlinstance SET is_default = FALSE WHERE is_default = TRUE AND id <> $1",
        )
        .bind(updated.id)
        .execute(&state.pool)
        .await;
    }
    state
        .record_audit(
            Some(&updated),
            None,
            caller_user_id(&headers),
            "console",
            &updated.default_database,
            "instance.update",
            "",
            0,
            0,
            true,
            "",
        )
        .await;
    Json(updated.to_api_json()).into_response()
}

async fn delete_instance(
    State(state): State<Arc<MySqlPluginState>>,
    headers: HeaderMap,
    Path(instance_id): Path<i64>,
) -> Response {
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    state
        .record_audit(
            Some(&instance),
            None,
            caller_user_id(&headers),
            "console",
            &instance.default_database,
            "instance.delete",
            "",
            0,
            0,
            true,
            "",
        )
        .await;
    if let Err(error) = sqlx::query("DELETE FROM public.mysql_mysqlinstance WHERE id = $1")
        .bind(instance_id)
        .execute(&state.pool)
        .await
    {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("删除 MySQL 实例失败：{error}"),
        );
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn test_instance(
    State(state): State<Arc<MySqlPluginState>>,
    headers: HeaderMap,
    Path(instance_id): Path<i64>,
) -> Response {
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let started = Instant::now();
    let mysql_pool = match connect_mysql_pool(&state, &instance, None).await {
        Ok(pool) => pool,
        Err((status, message)) => return error_response(status, message),
    };
    let version: String = match sqlx::query_scalar("SELECT VERSION()")
        .fetch_one(&mysql_pool)
        .await
    {
        Ok(value) => value,
        Err(error) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                format!("测试 MySQL 连接失败：{error}"),
            );
        }
    };
    let database_rows = sqlx::query("SHOW DATABASES")
        .fetch_all(&mysql_pool)
        .await
        .unwrap_or_default();
    let databases: Vec<String> = database_rows
        .into_iter()
        .filter_map(|row| row.try_get::<String, _>(0).ok())
        .filter(|name| !SYSTEM_DATABASES.contains(&name.as_str()))
        .collect();
    let latency_ms = started.elapsed().as_millis() as i32;
    let truncated_version: String = version.chars().take(128).collect();
    let _ = sqlx::query(
        "UPDATE public.mysql_mysqlinstance
         SET last_version = $2, last_latency_ms = $3, last_checked_at = NOW(), updated_at = NOW()
         WHERE id = $1",
    )
    .bind(instance.id)
    .bind(&truncated_version)
    .bind(latency_ms)
    .execute(&state.pool)
    .await;
    state
        .record_audit(
            Some(&instance),
            None,
            caller_user_id(&headers),
            "console",
            &instance.default_database,
            "instance.test",
            "",
            0,
            latency_ms,
            true,
            "",
        )
        .await;
    Json(json!({
        "connected": true,
        "version": version,
        "latency_ms": latency_ms,
        "database_count": databases.len(),
        "databases": databases
    }))
    .into_response()
}

#[derive(Deserialize, Default)]
struct DatabaseQueryParams {
    database: Option<String>,
    project_id: Option<i64>,
}

async fn list_databases(
    State(state): State<Arc<MySqlPluginState>>,
    headers: HeaderMap,
    Path(instance_id): Path<i64>,
    Query(query): Query<DatabaseQueryParams>,
) -> Response {
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if !instance.enabled {
        return error_response(StatusCode::FORBIDDEN, "目标 MySQL 实例已停用。");
    }
    let mysql_pool = match connect_mysql_pool(&state, &instance, None).await {
        Ok(pool) => pool,
        Err((status, message)) => return error_response(status, message),
    };
    let rows = match sqlx::query("SHOW DATABASES").fetch_all(&mysql_pool).await {
        Ok(items) => items,
        Err(error) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                format!("获取数据库列表失败：{error}"),
            );
        }
    };
    let mut databases: Vec<String> = rows
        .into_iter()
        .filter_map(|row| row.try_get::<String, _>(0).ok())
        .filter(|name| !SYSTEM_DATABASES.contains(&name.as_str()))
        .collect();
    if let (Some(project_id), false) = (query.project_id, is_platform_owner(&headers)) {
        match fetch_binding_for_project_instance(&state.pool, project_id, instance.id).await {
            Ok(Some(binding)) if !binding.allowed_databases.is_empty() => {
                databases.retain(|database| {
                    binding
                        .allowed_databases
                        .iter()
                        .any(|pattern| matches_glob(pattern, database))
                });
            }
            Ok(Some(_)) => {}
            Ok(None) => databases.clear(),
            Err((status, message)) => return error_response(status, message),
        }
    }
    Json(json!({
        "instance": instance.slug,
        "databases": databases
    }))
    .into_response()
}

async fn list_tables(
    State(state): State<Arc<MySqlPluginState>>,
    headers: HeaderMap,
    Path(instance_id): Path<i64>,
    Query(query): Query<DatabaseQueryParams>,
) -> Response {
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let database = match resolve_effective_database(
        &state.pool,
        &instance,
        query.project_id,
        query.database.as_deref(),
    )
    .await
    {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if database.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "请先指定要查看的数据库名称。");
    }
    if let Err(message) = validate_identifier(&database) {
        return error_response(StatusCode::BAD_REQUEST, message);
    }
    if let Err((status, message)) = assert_database_allowed(
        &state.pool,
        &headers,
        &instance,
        &database,
        query.project_id,
        false,
    )
    .await
    {
        return error_response(status, message);
    }
    let mysql_pool = match connect_mysql_pool(&state, &instance, Some(&database)).await {
        Ok(pool) => pool,
        Err((status, message)) => return error_response(status, message),
    };
    let rows = match sqlx::query(
        "SELECT TABLE_NAME, TABLE_TYPE, COALESCE(ENGINE, ''), COALESCE(TABLE_ROWS, 0),
                COALESCE(DATA_LENGTH, 0), COALESCE(TABLE_COMMENT, '')
         FROM information_schema.TABLES
         WHERE TABLE_SCHEMA = ?
         ORDER BY TABLE_NAME ASC",
    )
    .bind(&database)
    .fetch_all(&mysql_pool)
    .await
    {
        Ok(items) => items,
        Err(error) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                format!("获取数据库 {database} 表列表失败：{error}"),
            );
        }
    };
    let tables: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            let name: String = row.try_get(0).unwrap_or_default();
            let table_type: String = row.try_get(1).unwrap_or_default();
            let engine: String = row.try_get(2).unwrap_or_default();
            let estimated_rows: u64 = row
                .try_get::<u64, _>(3)
                .or_else(|_| row.try_get::<i64, _>(3).map(|value| value.max(0) as u64))
                .unwrap_or(0);
            let data_length: u64 = row
                .try_get::<u64, _>(4)
                .or_else(|_| row.try_get::<i64, _>(4).map(|value| value.max(0) as u64))
                .unwrap_or(0);
            let comment: String = row.try_get(5).unwrap_or_default();
            json!({
                "name": name,
                "table_type": table_type,
                "engine": engine,
                "estimated_rows": estimated_rows,
                "data_length": data_length,
                "comment": comment
            })
        })
        .collect();
    Json(json!({
        "instance": instance.slug,
        "database": database,
        "tables": tables
    }))
    .into_response()
}

async fn describe_table(
    State(state): State<Arc<MySqlPluginState>>,
    headers: HeaderMap,
    Path((instance_id, table_name)): Path<(i64, String)>,
    Query(query): Query<DatabaseQueryParams>,
) -> Response {
    if let Err(message) = validate_identifier(&table_name) {
        return error_response(StatusCode::BAD_REQUEST, message);
    }
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let database = match resolve_effective_database(
        &state.pool,
        &instance,
        query.project_id,
        query.database.as_deref(),
    )
    .await
    {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if database.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "请先指定数据库名称。");
    }
    if let Err(message) = validate_identifier(&database) {
        return error_response(StatusCode::BAD_REQUEST, message);
    }
    if let Err((status, message)) = assert_database_allowed(
        &state.pool,
        &headers,
        &instance,
        &database,
        query.project_id,
        false,
    )
    .await
    {
        return error_response(status, message);
    }
    let mysql_pool = match connect_mysql_pool(&state, &instance, Some(&database)).await {
        Ok(pool) => pool,
        Err((status, message)) => return error_response(status, message),
    };
    let rows = match sqlx::query(
        "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COALESCE(COLUMN_KEY, ''),
                COLUMN_DEFAULT, COALESCE(EXTRA, ''), COALESCE(COLUMN_COMMENT, '')
         FROM information_schema.COLUMNS
         WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?
         ORDER BY ORDINAL_POSITION ASC",
    )
    .bind(&database)
    .bind(&table_name)
    .fetch_all(&mysql_pool)
    .await
    {
        Ok(items) => items,
        Err(error) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                format!("获取数据表 {database}.{table_name} 字段结构失败：{error}"),
            );
        }
    };
    let columns: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            let name: String = row.try_get(0).unwrap_or_default();
            let column_type: String = row.try_get(1).unwrap_or_default();
            let nullable_text: String = row.try_get(2).unwrap_or_default();
            let column_key: String = row.try_get(3).unwrap_or_default();
            let column_default: Option<String> = row.try_get(4).ok().flatten();
            let extra: String = row.try_get(5).unwrap_or_default();
            let comment: String = row.try_get(6).unwrap_or_default();
            json!({
                "name": name,
                "type": column_type,
                "nullable": nullable_text.eq_ignore_ascii_case("YES"),
                "key": column_key,
                "default": column_default,
                "extra": extra,
                "comment": comment
            })
        })
        .collect();
    Json(json!({
        "instance": instance.slug,
        "database": database,
        "table": table_name,
        "columns": columns
    }))
    .into_response()
}

#[derive(Deserialize)]
struct QueryRequestPayload {
    #[serde(default)]
    database: String,
    sql: String,
    max_rows: Option<usize>,
    project_id: Option<i64>,
}

async fn query_instance(
    State(state): State<Arc<MySqlPluginState>>,
    headers: HeaderMap,
    Path(instance_id): Path<i64>,
    Query(query_params): Query<DatabaseQueryParams>,
    Json(payload): Json<QueryRequestPayload>,
) -> Response {
    let operator_id = caller_user_id(&headers);
    let project_id = payload.project_id.or(query_params.project_id);
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let requested_db = if payload.database.trim().is_empty() {
        query_params.database.as_deref()
    } else {
        Some(payload.database.as_str())
    };
    let database = match resolve_effective_database(&state.pool, &instance, project_id, requested_db).await {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) = assert_database_allowed(
        &state.pool,
        &headers,
        &instance,
        &database,
        project_id,
        true,
    )
    .await
    {
        state
            .record_audit(
                Some(&instance),
                project_id,
                operator_id,
                "console",
                &database,
                "query.readonly",
                &payload.sql,
                0,
                0,
                false,
                &message,
            )
            .await;
        return error_response(status, message);
    }
    match execute_readonly_query(&state, &instance, Some(&database), &payload.sql, payload.max_rows)
        .await
    {
        Ok(result) => {
            state
                .record_audit(
                    Some(&instance),
                    project_id,
                    operator_id,
                    "console",
                    &database,
                    "query.readonly",
                    &payload.sql,
                    result["row_count"].as_i64().unwrap_or(0) as i32,
                    result["elapsed_ms"].as_i64().unwrap_or(0) as i32,
                    true,
                    "",
                )
                .await;
            Json(result).into_response()
        }
        Err((status, message)) => {
            state
                .record_audit(
                    Some(&instance),
                    project_id,
                    operator_id,
                    "console",
                    &database,
                    "query.readonly",
                    &payload.sql,
                    0,
                    0,
                    false,
                    &message,
                )
                .await;
            error_response(status, message)
        }
    }
}

#[derive(Deserialize, Default)]
struct BindingListQuery {
    project_id: Option<i64>,
}

async fn list_bindings(
    State(state): State<Arc<MySqlPluginState>>,
    Query(query): Query<BindingListQuery>,
) -> Response {
    let rows = match sqlx::query(
        "SELECT b.id::bigint AS id,
                b.project_id::bigint AS project_id,
                COALESCE(p.name, '') AS project_name,
                b.instance_id::bigint AS instance_id,
                COALESCE(i.name, '') AS instance_name,
                COALESCE(i.slug, '') AS instance_slug,
                b.allowed_databases,
                b.default_database,
                b.allow_custom_sql,
                b.created_at,
                b.updated_at
         FROM public.mysql_mysqlprojectbinding b
         LEFT JOIN public.projects_project p ON p.id = b.project_id
         LEFT JOIN public.mysql_mysqlinstance i ON i.id = b.instance_id
         WHERE ($1::bigint IS NULL OR b.project_id = $1)
         ORDER BY b.project_id ASC, b.instance_id ASC",
    )
    .bind(query.project_id)
    .fetch_all(&state.pool)
    .await
    {
        Ok(items) => items,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询 MySQL 项目绑定失败：{error}"),
            );
        }
    };
    let mut results = Vec::with_capacity(rows.len());
    for row in rows {
        match MySqlBindingRow::from_pg_row(&row) {
            Ok(binding) => results.push(binding.to_api_json()),
            Err(error) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("解析 MySQL 项目绑定失败：{error}"),
                );
            }
        }
    }
    Json(json!({ "results": results })).into_response()
}

#[derive(Deserialize)]
struct CreateBindingPayload {
    project: i64,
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
) -> Response {
    let cleaned_allowed: Vec<String> = payload
        .allowed_databases
        .into_iter()
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect();
    let inserted_id: i64 = match sqlx::query_scalar(
        "INSERT INTO public.mysql_mysqlprojectbinding
         (project_id, instance_id, allowed_databases, default_database, allow_custom_sql,
          created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, NOW(), NOW())
         RETURNING id::bigint",
    )
    .bind(payload.project)
    .bind(payload.instance)
    .bind(json!(cleaned_allowed))
    .bind(payload.default_database.trim())
    .bind(payload.allow_custom_sql)
    .fetch_one(&state.pool)
    .await
    {
        Ok(id) => id,
        Err(error) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                format!("创建 MySQL 项目绑定失败：{error}"),
            );
        }
    };
    match fetch_binding_by_id(&state.pool, inserted_id).await {
        Ok(binding) => (StatusCode::CREATED, Json(binding.to_api_json())).into_response(),
        Err((status, message)) => error_response(status, message),
    }
}

async fn update_binding(
    State(state): State<Arc<MySqlPluginState>>,
    Path(binding_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    let existing = match fetch_binding_by_id(&state.pool, binding_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let allowed_databases = match payload.get("allowed_databases") {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(|item| item.trim().to_string())
            .filter(|item| !item.is_empty())
            .collect(),
        Some(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "allowed_databases 必须是字符串列表。",
            );
        }
        None => existing.allowed_databases,
    };
    let default_database = payload
        .get("default_database")
        .and_then(Value::as_str)
        .map(|value| value.trim().to_string())
        .unwrap_or(existing.default_database);
    let allow_custom_sql = payload
        .get("allow_custom_sql")
        .and_then(Value::as_bool)
        .unwrap_or(existing.allow_custom_sql);
    if let Err(error) = sqlx::query(
        "UPDATE public.mysql_mysqlprojectbinding
         SET allowed_databases = $2, default_database = $3, allow_custom_sql = $4, updated_at = NOW()
         WHERE id = $1",
    )
    .bind(binding_id)
    .bind(json!(allowed_databases))
    .bind(&default_database)
    .bind(allow_custom_sql)
    .execute(&state.pool)
    .await
    {
        return error_response(
            StatusCode::BAD_REQUEST,
            format!("更新 MySQL 项目绑定失败：{error}"),
        );
    }
    match fetch_binding_by_id(&state.pool, binding_id).await {
        Ok(binding) => Json(binding.to_api_json()).into_response(),
        Err((status, message)) => error_response(status, message),
    }
}

async fn delete_binding(
    State(state): State<Arc<MySqlPluginState>>,
    Path(binding_id): Path<i64>,
) -> Response {
    let affected = match sqlx::query("DELETE FROM public.mysql_mysqlprojectbinding WHERE id = $1")
        .bind(binding_id)
        .execute(&state.pool)
        .await
    {
        Ok(result) => result.rows_affected(),
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("删除 MySQL 项目绑定失败：{error}"),
            );
        }
    };
    if affected == 0 {
        return error_response(StatusCode::NOT_FOUND, "指定的项目数据库授权绑定不存在。");
    }
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize, Default)]
struct AuditLogQuery {
    project_id: Option<i64>,
    instance_id: Option<i64>,
    page: Option<i64>,
    page_size: Option<i64>,
}

async fn list_audit_logs(
    State(state): State<Arc<MySqlPluginState>>,
    Query(query): Query<AuditLogQuery>,
) -> Response {
    let page = query.page.unwrap_or(1).max(1);
    let page_size = query.page_size.unwrap_or(20).clamp(1, 100);
    let offset = (page - 1) * page_size;
    let total: i64 = match sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM public.mysql_mysqlauditlog
         WHERE ($1::bigint IS NULL OR project_id = $1)
           AND ($2::bigint IS NULL OR instance_id = $2)",
    )
    .bind(query.project_id)
    .bind(query.instance_id)
    .fetch_one(&state.pool)
    .await
    {
        Ok(count) => count,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("统计 MySQL 审计日志失败：{error}"),
            );
        }
    };
    let rows = match sqlx::query(
        "SELECT l.id::bigint AS id,
                l.instance_id::bigint AS instance_id,
                l.instance_slug,
                l.project_id::bigint AS project_id,
                l.operator_id::bigint AS operator_id,
                COALESCE(u.username, '') AS operator_name,
                l.source,
                l.database_name,
                l.action,
                l.sql_preview,
                l.row_count,
                l.elapsed_ms,
                l.succeeded,
                l.error_message,
                l.created_at
         FROM public.mysql_mysqlauditlog l
         LEFT JOIN public.users_user u ON u.id = l.operator_id
         WHERE ($1::bigint IS NULL OR l.project_id = $1)
           AND ($2::bigint IS NULL OR l.instance_id = $2)
         ORDER BY l.created_at DESC, l.id DESC
         LIMIT $3 OFFSET $4",
    )
    .bind(query.project_id)
    .bind(query.instance_id)
    .bind(page_size)
    .bind(offset)
    .fetch_all(&state.pool)
    .await
    {
        Ok(items) => items,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询 MySQL 审计日志失败：{error}"),
            );
        }
    };
    let results: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            json!({
                "id": row.try_get::<i64, _>("id").unwrap_or_default(),
                "instance": row.try_get::<Option<i64>, _>("instance_id").ok().flatten(),
                "instance_slug": row.try_get::<String, _>("instance_slug").unwrap_or_default(),
                "project": row.try_get::<Option<i64>, _>("project_id").ok().flatten(),
                "operator": row.try_get::<Option<i64>, _>("operator_id").ok().flatten(),
                "operator_name": row.try_get::<String, _>("operator_name").unwrap_or_default(),
                "source": row.try_get::<String, _>("source").unwrap_or_default(),
                "database_name": row.try_get::<String, _>("database_name").unwrap_or_default(),
                "action": row.try_get::<String, _>("action").unwrap_or_default(),
                "sql_preview": row.try_get::<String, _>("sql_preview").unwrap_or_default(),
                "row_count": row.try_get::<i32, _>("row_count").unwrap_or(0),
                "elapsed_ms": row.try_get::<i32, _>("elapsed_ms").unwrap_or(0),
                "succeeded": row.try_get::<bool, _>("succeeded").unwrap_or(true),
                "error_message": row.try_get::<String, _>("error_message").unwrap_or_default(),
                "created_at": row.try_get::<DateTime<Utc>, _>("created_at").ok()
            })
        })
        .collect();
    let next = if offset + (results.len() as i64) < total {
        Some(format!("/api/mysql/audit-logs/?page={}&page_size={page_size}", page + 1))
    } else {
        None
    };
    let previous = if page > 1 {
        Some(format!("/api/mysql/audit-logs/?page={}&page_size={page_size}", page - 1))
    } else {
        None
    };
    Json(json!({
        "count": total,
        "next": next,
        "previous": previous,
        "results": results
    }))
    .into_response()
}

async fn internal_execute_component(
    State(state): State<Arc<MySqlPluginState>>,
    Json(body): Json<Value>,
) -> Response {
    let inputs = body.get("inputs").cloned().unwrap_or_else(|| json!({}));
    let sql = inputs.get("sql").and_then(Value::as_str).unwrap_or("");
    let reference = inputs
        .get("instance_id")
        .or_else(|| inputs.get("instance"))
        .or_else(|| inputs.get("instance_slug"))
        .cloned()
        .unwrap_or(Value::Null);
    let instance = match fetch_instance_by_reference(&state.pool, &reference).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let database = inputs.get("database").and_then(Value::as_str);
    let max_rows = inputs
        .get("max_rows")
        .and_then(Value::as_u64)
        .map(|value| value as usize);
    match execute_readonly_query(&state, &instance, database, sql, max_rows).await {
        Ok(result) => Json(result).into_response(),
        Err((status, message)) => error_response(status, message),
    }
}

async fn internal_call_mcp(
    State(state): State<Arc<MySqlPluginState>>,
    headers: HeaderMap,
    Path(tool_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let arguments = body.get("arguments").cloned().unwrap_or_else(|| json!({}));
    match tool_name.as_str() {
        "mysql_list_instances" => {
            let project_id = arguments.get("project_id").and_then(Value::as_i64);
            list_instances(
                State(state),
                headers,
                Query(InstanceListQuery {
                    project_id,
                    enabled_only: Some("true".to_string()),
                }),
            )
            .await
        }
        "mysql_query_readonly" => {
            internal_execute_component(State(state), Json(json!({ "inputs": arguments }))).await
        }
        "mysql_list_tables" => {
            let reference = arguments
                .get("instance_id")
                .or_else(|| arguments.get("instance"))
                .cloned()
                .unwrap_or(Value::Null);
            let instance = match fetch_instance_by_reference(&state.pool, &reference).await {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let database = arguments
                .get("database")
                .and_then(Value::as_str)
                .map(str::to_string);
            let project_id = arguments.get("project_id").and_then(Value::as_i64);
            list_tables(
                State(state),
                headers,
                Path(instance.id),
                Query(DatabaseQueryParams {
                    database,
                    project_id,
                }),
            )
            .await
        }
        "mysql_describe_table" => {
            let reference = arguments
                .get("instance_id")
                .or_else(|| arguments.get("instance"))
                .cloned()
                .unwrap_or(Value::Null);
            let instance = match fetch_instance_by_reference(&state.pool, &reference).await {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let table_name = arguments
                .get("table_name")
                .or_else(|| arguments.get("table"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let database = arguments
                .get("database")
                .and_then(Value::as_str)
                .map(str::to_string);
            let project_id = arguments.get("project_id").and_then(Value::as_i64);
            describe_table(
                State(state),
                headers,
                Path((instance.id, table_name)),
                Query(DatabaseQueryParams {
                    database,
                    project_id,
                }),
            )
            .await
        }
        other => error_response(StatusCode::NOT_FOUND, format!("未知 MySQL MCP 工具：{other}")),
    }
}

async fn internal_call_service(
    State(state): State<Arc<MySqlPluginState>>,
    headers: HeaderMap,
    Path(service_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let payload = body.get("payload").cloned().unwrap_or_else(|| json!({}));
    match (service_name.as_str(), method) {
        ("mysql.instances", "list_instances") => {
            let rows = match sqlx::query(
                "SELECT id::bigint AS id, name, slug, environment, host, port, username,
                        encrypted_password, default_database, charset, ssl_mode, connect_timeout,
                        read_timeout, max_rows, is_default, enabled, description, last_version,
                        last_latency_ms, last_checked_at, created_at, updated_at
                 FROM public.mysql_mysqlinstance
                 WHERE enabled = TRUE
                 ORDER BY is_default DESC, name ASC, id ASC",
            )
            .fetch_all(&state.pool)
            .await
            {
                Ok(items) => items,
                Err(error) => {
                    return error_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("查询 MySQL 实例列表失败：{error}"),
                    );
                }
            };
            let items: Vec<Value> = rows
                .into_iter()
                .filter_map(|row| MySqlInstanceRow::from_pg_row(&row).ok())
                .map(|instance| instance.to_summary_json(""))
                .collect();
            Json(Value::Array(items)).into_response()
        }
        ("mysql.instances", "get_instance") => {
            let reference = payload
                .get("instance_reference")
                .or_else(|| payload.get("instance_id"))
                .or_else(|| payload.get("instance"))
                .cloned()
                .unwrap_or(Value::Null);
            match fetch_instance_by_reference(&state.pool, &reference).await {
                Ok(instance) => Json(instance.to_summary_json("")).into_response(),
                Err((status, message)) => error_response(status, message),
            }
        }
        ("mysql.instances", "list_databases") => {
            let reference = payload
                .get("instance_reference")
                .or_else(|| payload.get("instance_id"))
                .cloned()
                .unwrap_or(Value::Null);
            let instance = match fetch_instance_by_reference(&state.pool, &reference).await {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            list_databases(
                State(state),
                headers,
                Path(instance.id),
                Query(DatabaseQueryParams {
                    database: None,
                    project_id: payload.get("project_id").and_then(Value::as_i64),
                }),
            )
            .await
        }
        ("mysql.query", "execute_readonly") => {
            internal_execute_component(State(state), Json(json!({ "inputs": payload }))).await
        }
        _ => error_response(
            StatusCode::NOT_FOUND,
            format!("未知服务调用：{service_name}.{method}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(validate_readonly_sql("WITH cte AS (SELECT 1) SELECT * FROM cte").is_ok());
        assert_eq!(enforce_row_limit(500, 200).unwrap(), 200);
    }

    #[test]
    fn matches_database_glob_patterns() {
        assert!(matches_glob("gem_*", "gem_game_feature_one"));
        assert!(!matches_glob("gem_*", "other_db"));
        assert!(matches_glob("*", "anything"));
        assert!(matches_glob("app_?_prod", "app_1_prod"));
    }

    #[test]
    fn serializes_instance_without_password_leakage() {
        let now = Utc::now();
        let instance = MySqlInstanceRow {
            id: 1,
            name: "内网游戏库 (internal)".to_string(),
            slug: "internal-gem-game".to_string(),
            environment: "dev".to_string(),
            host: "192.168.110.212".to_string(),
            port: 3306,
            username: "root".to_string(),
            encrypted_password: "enc::secret".to_string(),
            default_database: "gem_game_feature_one".to_string(),
            charset: "utf8mb4".to_string(),
            ssl_mode: "disabled".to_string(),
            connect_timeout: 5,
            read_timeout: 15,
            max_rows: 500,
            is_default: true,
            enabled: true,
            description: String::new(),
            last_version: "8.0.45".to_string(),
            last_latency_ms: Some(17),
            last_checked_at: Some(now),
            created_at: now,
            updated_at: now,
        };
        let payload = instance.to_api_json();
        assert_eq!(payload["has_password"], json!(true));
        assert_eq!(payload["last_version"], json!("8.0.45"));
        assert!(payload.get("password").is_none());
        assert!(payload.get("encrypted_password").is_none());
    }
}
