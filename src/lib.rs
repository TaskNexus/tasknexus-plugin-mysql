pub mod auth;
pub mod cleanup;
pub mod client;

use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, patch, post},
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use tower::Layer;
use tower_http::cors::CorsLayer;
use tower_http::normalize_path::{NormalizePath, NormalizePathLayer};

pub use auth::{
    AuthenticatedCaller, PluginAccessPolicyRow, PluginActionRule, ProjectBindingAccess,
    authorize_database_access, check_binding_database_access, decode_header_value,
    evaluate_permission_decision, evaluate_plugin_access, filter_databases_with_bindings,
    match_database_patterns, matches_glob, parse_access_policy, parse_optional_i64_value,
    verify_internal_token,
};
pub use client::{
    MAX_ROWS_HARD_LIMIT, SYSTEM_DATABASES, decode_bit_bytes, decode_bytes_utf8_or_base64,
    decode_decimal_text, encode_binary_base64, enforce_row_limit, format_mysql_time,
    format_naive_date, format_naive_datetime, prepare_parameterized_sql, validate_identifier,
    validate_readonly_sql, validate_readonly_sql_with_status,
};

use auth::{
    AuthenticatedHttpUser, AuthenticatedMcpUser, VerifiedInternalToken,
    assert_instance_database_access, list_authorized_project_ids, parse_allowed_database_patterns,
    parse_optional_i64_text, parse_optional_usize_value, require_mysql_permission,
    resolve_database_filter_bindings, resolve_effective_database, resolve_optional_service_caller,
    verify_project_exists,
};
use cleanup::{internal_cleanup_preview, internal_cleanup_providers, internal_cleanup_run};
use client::{
    describe_database_table, execute_readonly_query, list_database_tables, list_server_databases,
    test_instance_connection,
};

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
        Ok(Self {
            id: row.try_get("id")?,
            project_id: row.try_get("project_id")?,
            project_name: row.try_get("project_name")?,
            instance_id: row.try_get("instance_id")?,
            instance_name: row.try_get("instance_name")?,
            instance_slug: row.try_get("instance_slug")?,
            allowed_databases: parse_allowed_database_patterns(&raw_allowed),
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

    pub(crate) async fn encrypt_secret(
        &self,
        plaintext: &str,
    ) -> Result<String, (StatusCode, String)> {
        if plaintext.is_empty() {
            return Ok(String::new());
        }
        if self.host_url.is_empty() {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "未配置宿主服务地址 TASKNEXUS_HOST_URL，无法加密密码。".to_string(),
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
                    "宿主加密接口响应缺少 ciphertext 字段。".to_string(),
                )
            })
    }

    pub(crate) async fn decrypt_secret(
        &self,
        ciphertext: &str,
    ) -> Result<String, (StatusCode, String)> {
        if ciphertext.is_empty() {
            return Ok(String::new());
        }
        if self.host_url.is_empty() {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                "未配置宿主服务地址 TASKNEXUS_HOST_URL，无法解密密码。".to_string(),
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
                    "宿主解密接口响应缺少 plaintext 字段。".to_string(),
                )
            })
    }

    #[allow(clippy::too_many_arguments)]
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
        let truncated_database: String = database_name.chars().take(128).collect();
        let truncated_action: String = action.chars().take(64).collect();
        let truncated_sql: String = sql_preview.chars().take(2000).collect();
        let truncated_error: String = error_message.chars().take(4096).collect();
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
        .bind(&truncated_database)
        .bind(&truncated_action)
        .bind(&truncated_sql)
        .bind(row_count.max(0))
        .bind(elapsed_ms.max(0))
        .bind(succeeded)
        .bind(&truncated_error)
        .execute(&self.pool)
        .await;
    }
}

pub(crate) fn error_response(status: StatusCode, message: impl Into<String>) -> Response {
    let text = message.into();
    (status, Json(json!({ "detail": text, "error": text }))).into_response()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceDispatchTarget {
    InstancesList,
    InstancesGet,
    InstancesListDatabases,
    InstancesListTables,
    InstancesDescribeTable,
    InstancesAssertAccess,
    QueryExecuteReadonly,
}

pub fn resolve_service_dispatch(
    service_name: &str,
    method_name: &str,
) -> Option<ServiceDispatchTarget> {
    match (service_name, method_name) {
        ("mysql.instances", "list_instances") => Some(ServiceDispatchTarget::InstancesList),
        ("mysql.instances", "get_instance") => Some(ServiceDispatchTarget::InstancesGet),
        ("mysql.instances", "list_databases") => {
            Some(ServiceDispatchTarget::InstancesListDatabases)
        }
        ("mysql.instances", "list_tables") => Some(ServiceDispatchTarget::InstancesListTables),
        ("mysql.instances", "describe_table") => {
            Some(ServiceDispatchTarget::InstancesDescribeTable)
        }
        ("mysql.instances", "assert_access") => Some(ServiceDispatchTarget::InstancesAssertAccess),
        ("mysql.instances", "query_readonly")
        | ("mysql.instances", "execute_readonly")
        | ("mysql.query", "execute_readonly")
        | ("mysql.query", "query_readonly") => Some(ServiceDispatchTarget::QueryExecuteReadonly),
        _ => None,
    }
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
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询 MySQL 实例失败：{error}"),
        )
    })?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "指定的 MySQL 实例不存在。".to_string()))?;
    MySqlInstanceRow::from_pg_row(&row).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("解析 MySQL 实例记录失败：{error}"),
        )
    })
}

async fn fetch_enabled_instance_by_reference(
    pool: &PgPool,
    reference: &Value,
) -> Result<MySqlInstanceRow, (StatusCode, String)> {
    if let Some(instance_id) = reference
        .as_i64()
        .or_else(|| reference.as_str().and_then(|text| text.trim().parse::<i64>().ok()))
    {
        let row = sqlx::query(
            "SELECT id::bigint AS id, name, slug, environment, host, port, username,
                    encrypted_password, default_database, charset, ssl_mode, connect_timeout,
                    read_timeout, max_rows, is_default, enabled, description, last_version,
                    last_latency_ms, last_checked_at, created_at, updated_at
             FROM public.mysql_mysqlinstance
             WHERE id = $1 AND enabled = TRUE
             LIMIT 1",
        )
        .bind(instance_id)
        .fetch_optional(pool)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询 MySQL 实例失败：{error}"),
            )
        })?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("未找到已启用的 MySQL 实例：{instance_id}"),
            )
        })?;
        return MySqlInstanceRow::from_pg_row(&row).map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("解析 MySQL 实例记录失败：{error}"),
            )
        });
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
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询默认 MySQL 实例失败：{error}"),
            )
        })?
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
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询 MySQL 实例失败：{error}"),
        )
    })?
    .ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("未找到已启用的 MySQL 实例：{slug}"),
        )
    })?;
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
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询项目绑定失败：{error}"),
        )
    })?
    .ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            "指定的项目数据库授权绑定不存在。".to_string(),
        )
    })?;
    MySqlBindingRow::from_pg_row(&row).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("解析项目绑定失败：{error}"),
        )
    })
}

async fn query_visible_instances_for_caller(
    pool: &PgPool,
    caller: &AuthenticatedCaller,
    project_id: Option<i64>,
    enabled_only: bool,
) -> Result<Vec<MySqlInstanceRow>, (StatusCode, String)> {
    let rows = match project_id {
        Some(target_project_id) => {
            require_mysql_permission(pool, caller, "mysql.view", Some(target_project_id)).await?;
            if caller.is_platform_owner() {
                if enabled_only {
                    sqlx::query(
                        "SELECT id::bigint AS id, name, slug, environment, host, port, username,
                                encrypted_password, default_database, charset, ssl_mode,
                                connect_timeout, read_timeout, max_rows, is_default, enabled,
                                description, last_version, last_latency_ms, last_checked_at,
                                created_at, updated_at
                         FROM public.mysql_mysqlinstance
                         WHERE enabled = TRUE
                         ORDER BY is_default DESC, name ASC, id ASC",
                    )
                    .fetch_all(pool)
                    .await
                } else {
                    sqlx::query(
                        "SELECT id::bigint AS id, name, slug, environment, host, port, username,
                                encrypted_password, default_database, charset, ssl_mode,
                                connect_timeout, read_timeout, max_rows, is_default, enabled,
                                description, last_version, last_latency_ms, last_checked_at,
                                created_at, updated_at
                         FROM public.mysql_mysqlinstance
                         ORDER BY is_default DESC, name ASC, id ASC",
                    )
                    .fetch_all(pool)
                    .await
                }
            } else {
                sqlx::query(
                    "SELECT i.id::bigint AS id, i.name, i.slug, i.environment, i.host, i.port,
                            i.username, i.encrypted_password, i.default_database, i.charset,
                            i.ssl_mode, i.connect_timeout, i.read_timeout, i.max_rows,
                            i.is_default, i.enabled, i.description, i.last_version,
                            i.last_latency_ms, i.last_checked_at, i.created_at, i.updated_at
                     FROM public.mysql_mysqlinstance i
                     INNER JOIN public.mysql_mysqlprojectbinding b ON b.instance_id = i.id
                     WHERE b.project_id = $1 AND i.enabled = TRUE
                     ORDER BY i.is_default DESC, i.name ASC, i.id ASC",
                )
                .bind(target_project_id)
                .fetch_all(pool)
                .await
            }
        }
        None => {
            let can_manage_all = caller.is_platform_owner()
                || require_mysql_permission(pool, caller, "mysql.manage", None)
                    .await
                    .is_ok();
            if can_manage_all {
                if enabled_only {
                    sqlx::query(
                        "SELECT id::bigint AS id, name, slug, environment, host, port, username,
                                encrypted_password, default_database, charset, ssl_mode,
                                connect_timeout, read_timeout, max_rows, is_default, enabled,
                                description, last_version, last_latency_ms, last_checked_at,
                                created_at, updated_at
                         FROM public.mysql_mysqlinstance
                         WHERE enabled = TRUE
                         ORDER BY is_default DESC, name ASC, id ASC",
                    )
                    .fetch_all(pool)
                    .await
                } else {
                    sqlx::query(
                        "SELECT id::bigint AS id, name, slug, environment, host, port, username,
                                encrypted_password, default_database, charset, ssl_mode,
                                connect_timeout, read_timeout, max_rows, is_default, enabled,
                                description, last_version, last_latency_ms, last_checked_at,
                                created_at, updated_at
                         FROM public.mysql_mysqlinstance
                         ORDER BY is_default DESC, name ASC, id ASC",
                    )
                    .fetch_all(pool)
                    .await
                }
            } else {
                let authorized_project_ids =
                    list_authorized_project_ids(pool, caller, "mysql.view").await?;
                if authorized_project_ids.is_empty() {
                    return Ok(Vec::new());
                }
                sqlx::query(
                    "SELECT DISTINCT i.id::bigint AS id, i.name, i.slug, i.environment, i.host,
                            i.port, i.username, i.encrypted_password, i.default_database, i.charset,
                            i.ssl_mode, i.connect_timeout, i.read_timeout, i.max_rows,
                            i.is_default, i.enabled, i.description, i.last_version,
                            i.last_latency_ms, i.last_checked_at, i.created_at, i.updated_at
                     FROM public.mysql_mysqlinstance i
                     INNER JOIN public.mysql_mysqlprojectbinding b ON b.instance_id = i.id
                     WHERE b.project_id = ANY($1) AND i.enabled = TRUE
                     ORDER BY i.is_default DESC, i.name ASC, i.id ASC",
                )
                .bind(&authorized_project_ids)
                .fetch_all(pool)
                .await
            }
        }
    }
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询 MySQL 实例列表失败：{error}"),
        )
    })?;

    let mut instances = Vec::with_capacity(rows.len());
    for row in rows {
        instances.push(MySqlInstanceRow::from_pg_row(&row).map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("解析 MySQL 实例列表失败：{error}"),
            )
        })?);
    }
    Ok(instances)
}

async fn query_instance_summaries(
    pool: &PgPool,
    caller: Option<&AuthenticatedCaller>,
    project_id: Option<i64>,
) -> Result<Vec<Value>, (StatusCode, String)> {
    let instances = match caller {
        Some(active_caller) => {
            query_visible_instances_for_caller(pool, active_caller, project_id, true).await?
        }
        None => {
            if let Some(target_project_id) = project_id {
                verify_project_exists(pool, target_project_id).await?;
            }
            let rows = sqlx::query(
                "SELECT id::bigint AS id, name, slug, environment, host, port, username,
                        encrypted_password, default_database, charset, ssl_mode, connect_timeout,
                        read_timeout, max_rows, is_default, enabled, description, last_version,
                        last_latency_ms, last_checked_at, created_at, updated_at
                 FROM public.mysql_mysqlinstance
                 WHERE enabled = TRUE
                 ORDER BY is_default DESC, name ASC, id ASC",
            )
            .fetch_all(pool)
            .await
            .map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("查询 MySQL 实例列表失败：{error}"),
                )
            })?;
            let mut parsed = Vec::with_capacity(rows.len());
            for row in rows {
                parsed.push(MySqlInstanceRow::from_pg_row(&row).map_err(|error| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("解析 MySQL 实例列表失败：{error}"),
                    )
                })?);
            }
            parsed
        }
    };

    let mut default_databases_by_instance = std::collections::HashMap::<i64, String>::new();
    if let Some(target_project_id) = project_id {
        let binding_rows = sqlx::query(
            "SELECT instance_id::bigint AS instance_id, default_database
             FROM public.mysql_mysqlprojectbinding
             WHERE project_id = $1",
        )
        .bind(target_project_id)
        .fetch_all(pool)
        .await
        .map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("查询项目默认数据库映射失败：{error}"),
            )
        })?;
        for row in binding_rows {
            let instance_id: i64 = row.try_get("instance_id").unwrap_or_default();
            let default_database: String = row.try_get("default_database").unwrap_or_default();
            if !default_database.trim().is_empty() {
                default_databases_by_instance.insert(instance_id, default_database);
            }
        }
    }

    Ok(instances
        .iter()
        .map(|instance| {
            let override_database = default_databases_by_instance
                .get(&instance.id)
                .map(String::as_str)
                .unwrap_or("");
            instance.to_summary_json(override_database)
        })
        .collect())
}

pub fn build_router(state: Arc<MySqlPluginState>) -> Router {
    Router::new()
        .route("/_internal/health", get(internal_health))
        .route("/_internal/manifest", get(internal_manifest))
        .route("/_internal/hooks/{hook_name}", post(internal_hook))
        .route(
            "/_internal/cleanup/providers",
            get(internal_cleanup_providers),
        )
        .route("/_internal/cleanup/preview", post(internal_cleanup_preview))
        .route("/_internal/cleanup/run", post(internal_cleanup_run))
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
            patch(update_binding)
                .put(update_binding)
                .delete(delete_binding),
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

async fn internal_manifest(_token: VerifiedInternalToken) -> Response {
    let manifest: Value = serde_json::from_str(include_str!("../plugin.json"))
        .unwrap_or_else(|_| json!({ "id": "mysql" }));
    Json(manifest).into_response()
}

async fn internal_hook(_token: VerifiedInternalToken) -> Response {
    Json(json!({ "ok": true })).into_response()
}

#[derive(Deserialize, Default)]
struct InstanceListQuery {
    project_id: Option<String>,
    enabled_only: Option<String>,
}

async fn list_instances(
    AuthenticatedHttpUser(caller): AuthenticatedHttpUser,
    State(state): State<Arc<MySqlPluginState>>,
    Query(query): Query<InstanceListQuery>,
) -> Response {
    let project_id = match parse_optional_i64_text(query.project_id.as_deref(), "项目 ID") {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let enabled_only = matches!(
        query
            .enabled_only
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes"
    );
    let instances = match query_visible_instances_for_caller(
        &state.pool,
        &caller,
        project_id,
        enabled_only,
    )
    .await
    {
        Ok(items) => items,
        Err((status, message)) => return error_response(status, message),
    };
    let results: Vec<Value> = instances.iter().map(MySqlInstanceRow::to_api_json).collect();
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

struct InstanceValidationInput<'input> {
    name: &'input str,
    host: &'input str,
    username: &'input str,
    port: i32,
    max_rows: i32,
    ssl_mode: &'input str,
    connect_timeout: i32,
    read_timeout: i32,
}

fn validate_instance_fields(input: InstanceValidationInput<'_>) -> Result<(), (StatusCode, String)> {
    if input.name.trim().is_empty()
        || input.host.trim().is_empty()
        || input.username.trim().is_empty()
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "实例名称、主机地址与用户名不能为空。".to_string(),
        ));
    }
    if !(1..=65535).contains(&input.port) {
        return Err((
            StatusCode::BAD_REQUEST,
            "端口号必须在 1 到 65535 之间。".to_string(),
        ));
    }
    if !(1..=5000).contains(&input.max_rows) {
        return Err((
            StatusCode::BAD_REQUEST,
            "最大返回行数必须在 1 到 5000 之间。".to_string(),
        ));
    }
    if !matches!(
        input.ssl_mode.trim().to_ascii_lowercase().as_str(),
        "disabled" | "preferred" | "required"
    ) {
        return Err((
            StatusCode::BAD_REQUEST,
            "ssl_mode 仅支持 disabled、preferred 或 required。".to_string(),
        ));
    }
    if !(1..=30).contains(&input.connect_timeout) {
        return Err((
            StatusCode::BAD_REQUEST,
            "连接超时时间必须在 1 到 30 秒之间。".to_string(),
        ));
    }
    if !(1..=120).contains(&input.read_timeout) {
        return Err((
            StatusCode::BAD_REQUEST,
            "查询超时时间必须在 1 到 120 秒之间。".to_string(),
        ));
    }
    Ok(())
}

async fn create_instance(
    AuthenticatedHttpUser(caller): AuthenticatedHttpUser,
    State(state): State<Arc<MySqlPluginState>>,
    Json(payload): Json<CreateInstancePayload>,
) -> Response {
    if let Err((status, message)) =
        require_mysql_permission(&state.pool, &caller, "mysql.manage", None).await
    {
        return error_response(status, message);
    }
    if let Err((status, message)) = validate_instance_fields(InstanceValidationInput {
        name: &payload.name,
        host: &payload.host,
        username: &payload.username,
        port: payload.port,
        max_rows: payload.max_rows,
        ssl_mode: &payload.ssl_mode,
        connect_timeout: payload.connect_timeout,
        read_timeout: payload.read_timeout,
    }) {
        return error_response(status, message);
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
    .bind(payload.ssl_mode.trim().to_ascii_lowercase())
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
            Some(caller.id),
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
    AuthenticatedHttpUser(caller): AuthenticatedHttpUser,
    State(state): State<Arc<MySqlPluginState>>,
    Path(instance_id): Path<i64>,
    Query(query): Query<InstanceListQuery>,
) -> Response {
    let project_id = match parse_optional_i64_text(query.project_id.as_deref(), "项目 ID") {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) = assert_instance_database_access(
        &state.pool,
        &caller,
        &instance,
        "",
        project_id,
        "mysql.view",
        false,
    )
    .await
    {
        return error_response(status, message);
    }
    Json(instance.to_api_json()).into_response()
}

async fn update_instance(
    AuthenticatedHttpUser(caller): AuthenticatedHttpUser,
    State(state): State<Arc<MySqlPluginState>>,
    Path(instance_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    if let Err((status, message)) =
        require_mysql_permission(&state.pool, &caller, "mysql.manage", None).await
    {
        return error_response(status, message);
    }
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
        .map(|value| value.trim().to_ascii_lowercase())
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
    if let Err((status, message)) = validate_instance_fields(InstanceValidationInput {
        name: &name,
        host: &host,
        username: &username,
        port,
        max_rows,
        ssl_mode: &ssl_mode,
        connect_timeout,
        read_timeout,
    }) {
        return error_response(status, message);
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
            Some(caller.id),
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
    AuthenticatedHttpUser(caller): AuthenticatedHttpUser,
    State(state): State<Arc<MySqlPluginState>>,
    Path(instance_id): Path<i64>,
) -> Response {
    if let Err((status, message)) =
        require_mysql_permission(&state.pool, &caller, "mysql.manage", None).await
    {
        return error_response(status, message);
    }
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    state
        .record_audit(
            Some(&instance),
            None,
            Some(caller.id),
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
    AuthenticatedHttpUser(caller): AuthenticatedHttpUser,
    State(state): State<Arc<MySqlPluginState>>,
    Path(instance_id): Path<i64>,
) -> Response {
    if let Err((status, message)) =
        require_mysql_permission(&state.pool, &caller, "mysql.manage", None).await
    {
        return error_response(status, message);
    }
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    match test_instance_connection(&state, &instance).await {
        Ok(result) => {
            let latency_ms = result["latency_ms"].as_i64().unwrap_or(0) as i32;
            state
                .record_audit(
                    Some(&instance),
                    None,
                    Some(caller.id),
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
            Json(result).into_response()
        }
        Err((status, message)) => {
            state
                .record_audit(
                    Some(&instance),
                    None,
                    Some(caller.id),
                    "console",
                    &instance.default_database,
                    "instance.test",
                    "",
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
struct DatabaseQueryParams {
    database: Option<String>,
    project_id: Option<String>,
}

async fn list_databases_for_caller(
    state: &MySqlPluginState,
    caller: &AuthenticatedCaller,
    instance: &MySqlInstanceRow,
    project_id: Option<i64>,
    include_system: bool,
) -> Result<Vec<String>, (StatusCode, String)> {
    let filter_bindings =
        resolve_database_filter_bindings(&state.pool, caller, instance, project_id).await?;
    if let Some(bindings) = &filter_bindings
        && (bindings.is_empty()
            || bindings
                .iter()
                .all(|binding| binding.allowed_databases.is_empty()))
    {
        return Ok(Vec::new());
    }
    let server_databases = list_server_databases(state, instance, include_system).await?;
    Ok(match filter_bindings {
        Some(bindings) => filter_databases_with_bindings(server_databases, &bindings),
        None => server_databases,
    })
}

async fn list_databases(
    AuthenticatedHttpUser(caller): AuthenticatedHttpUser,
    State(state): State<Arc<MySqlPluginState>>,
    Path(instance_id): Path<i64>,
    Query(query): Query<DatabaseQueryParams>,
) -> Response {
    let project_id = match parse_optional_i64_text(query.project_id.as_deref(), "项目 ID") {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let databases =
        match list_databases_for_caller(&state, &caller, &instance, project_id, false).await {
            Ok(items) => items,
            Err((status, message)) => return error_response(status, message),
        };
    Json(json!({
        "instance": instance.slug,
        "databases": databases
    }))
    .into_response()
}

async fn list_tables(
    AuthenticatedHttpUser(caller): AuthenticatedHttpUser,
    State(state): State<Arc<MySqlPluginState>>,
    Path(instance_id): Path<i64>,
    Query(query): Query<DatabaseQueryParams>,
) -> Response {
    let project_id = match parse_optional_i64_text(query.project_id.as_deref(), "项目 ID") {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let database = match resolve_effective_database(
        &state.pool,
        Some(&caller),
        &instance,
        project_id,
        query.database.as_deref(),
        "mysql.view",
    )
    .await
    {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if database.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "请先指定要查看的数据库名称。");
    }
    if let Err((status, message)) = validate_identifier(&database, "数据库") {
        return error_response(status, message);
    }
    if let Err((status, message)) = assert_instance_database_access(
        &state.pool,
        &caller,
        &instance,
        &database,
        project_id,
        "mysql.view",
        false,
    )
    .await
    {
        return error_response(status, message);
    }
    let tables = match list_database_tables(&state, &instance, &database).await {
        Ok(items) => items,
        Err((status, message)) => return error_response(status, message),
    };
    Json(json!({
        "instance": instance.slug,
        "database": database,
        "tables": tables
    }))
    .into_response()
}

async fn describe_table(
    AuthenticatedHttpUser(caller): AuthenticatedHttpUser,
    State(state): State<Arc<MySqlPluginState>>,
    Path((instance_id, table_name)): Path<(i64, String)>,
    Query(query): Query<DatabaseQueryParams>,
) -> Response {
    let project_id = match parse_optional_i64_text(query.project_id.as_deref(), "项目 ID") {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) = validate_identifier(&table_name, "数据表") {
        return error_response(status, message);
    }
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let database = match resolve_effective_database(
        &state.pool,
        Some(&caller),
        &instance,
        project_id,
        query.database.as_deref(),
        "mysql.view",
    )
    .await
    {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if database.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "请先指定数据库名称。");
    }
    if let Err((status, message)) = validate_identifier(&database, "数据库") {
        return error_response(status, message);
    }
    if let Err((status, message)) = assert_instance_database_access(
        &state.pool,
        &caller,
        &instance,
        &database,
        project_id,
        "mysql.view",
        false,
    )
    .await
    {
        return error_response(status, message);
    }
    let columns = match describe_database_table(&state, &instance, &database, &table_name).await {
        Ok(items) => items,
        Err((status, message)) => return error_response(status, message),
    };
    Json(json!({
        "instance": instance.slug,
        "database": database,
        "table": table_name,
        "columns": columns
    }))
    .into_response()
}

async fn query_instance(
    AuthenticatedHttpUser(caller): AuthenticatedHttpUser,
    State(state): State<Arc<MySqlPluginState>>,
    Path(instance_id): Path<i64>,
    Query(query_params): Query<DatabaseQueryParams>,
    Json(payload): Json<Value>,
) -> Response {
    let body_project_id = match parse_optional_i64_value(payload.get("project_id"), "项目 ID") {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let query_project_id =
        match parse_optional_i64_text(query_params.project_id.as_deref(), "项目 ID") {
            Ok(value) => value,
            Err((status, message)) => return error_response(status, message),
        };
    let project_id = body_project_id.or(query_project_id);
    let max_rows = match parse_optional_usize_value(payload.get("max_rows"), "max_rows") {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let sql = payload
        .get("sql")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let body_database = payload
        .get("database")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let requested_database = body_database.or(query_params.database.as_deref());
    let database = match resolve_effective_database(
        &state.pool,
        Some(&caller),
        &instance,
        project_id,
        requested_database,
        "mysql.query",
    )
    .await
    {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) = assert_instance_database_access(
        &state.pool,
        &caller,
        &instance,
        &database,
        project_id,
        "mysql.query",
        true,
    )
    .await
    {
        state
            .record_audit(
                Some(&instance),
                project_id,
                Some(caller.id),
                "console",
                &database,
                "query.readonly",
                sql,
                0,
                0,
                false,
                &message,
            )
            .await;
        return error_response(status, message);
    }
    match execute_readonly_query(&state, &instance, Some(&database), sql, None, max_rows).await {
        Ok(result) => {
            state
                .record_audit(
                    Some(&instance),
                    project_id,
                    Some(caller.id),
                    "console",
                    &database,
                    "query.readonly",
                    sql,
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
                    Some(caller.id),
                    "console",
                    &database,
                    "query.readonly",
                    sql,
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
    project_id: Option<String>,
}

async fn list_bindings(
    AuthenticatedHttpUser(caller): AuthenticatedHttpUser,
    State(state): State<Arc<MySqlPluginState>>,
    Query(query): Query<BindingListQuery>,
) -> Response {
    let project_id = match parse_optional_i64_text(query.project_id.as_deref(), "项目 ID") {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if let Some(target_project_id) = project_id {
        if let Err((status, message)) =
            require_mysql_permission(&state.pool, &caller, "mysql.view", Some(target_project_id))
                .await
        {
            return error_response(status, message);
        }
    } else if let Err((status, message)) =
        require_mysql_permission(&state.pool, &caller, "mysql.manage", None).await
    {
        return error_response(status, message);
    }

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
    .bind(project_id)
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

async fn create_binding(
    AuthenticatedHttpUser(caller): AuthenticatedHttpUser,
    State(state): State<Arc<MySqlPluginState>>,
    Json(payload): Json<Value>,
) -> Response {
    if let Err((status, message)) =
        require_mysql_permission(&state.pool, &caller, "mysql.manage", None).await
    {
        return error_response(status, message);
    }
    let project_id = match parse_optional_i64_value(payload.get("project"), "项目 ID") {
        Ok(Some(value)) => value,
        Ok(None) => return error_response(StatusCode::BAD_REQUEST, "请指定要绑定的项目 ID。"),
        Err((status, message)) => return error_response(status, message),
    };
    let instance_id = match parse_optional_i64_value(payload.get("instance"), "实例 ID") {
        Ok(Some(value)) => value,
        Ok(None) => return error_response(StatusCode::BAD_REQUEST, "请指定要绑定的实例 ID。"),
        Err((status, message)) => return error_response(status, message),
    };
    let allowed_databases = match payload.get("allowed_databases") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(_)) => {
            parse_allowed_database_patterns(payload.get("allowed_databases").unwrap())
        }
        Some(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "allowed_databases 必须是字符串列表。",
            );
        }
    };
    let default_database = payload
        .get("default_database")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let allow_custom_sql = payload
        .get("allow_custom_sql")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let inserted_id: i64 = match sqlx::query_scalar(
        "INSERT INTO public.mysql_mysqlprojectbinding
         (project_id, instance_id, allowed_databases, default_database, allow_custom_sql,
          created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, NOW(), NOW())
         RETURNING id::bigint",
    )
    .bind(project_id)
    .bind(instance_id)
    .bind(json!(allowed_databases))
    .bind(&default_database)
    .bind(allow_custom_sql)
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
    AuthenticatedHttpUser(caller): AuthenticatedHttpUser,
    State(state): State<Arc<MySqlPluginState>>,
    Path(binding_id): Path<i64>,
    Json(payload): Json<Value>,
) -> Response {
    if let Err((status, message)) =
        require_mysql_permission(&state.pool, &caller, "mysql.manage", None).await
    {
        return error_response(status, message);
    }
    let existing = match fetch_binding_by_id(&state.pool, binding_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let allowed_databases = match payload.get("allowed_databases") {
        Some(Value::Array(_)) => {
            parse_allowed_database_patterns(payload.get("allowed_databases").unwrap())
        }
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
    AuthenticatedHttpUser(caller): AuthenticatedHttpUser,
    State(state): State<Arc<MySqlPluginState>>,
    Path(binding_id): Path<i64>,
) -> Response {
    if let Err((status, message)) =
        require_mysql_permission(&state.pool, &caller, "mysql.manage", None).await
    {
        return error_response(status, message);
    }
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
    project_id: Option<String>,
    instance_id: Option<String>,
    page: Option<i64>,
    page_size: Option<i64>,
}

async fn list_audit_logs(
    AuthenticatedHttpUser(caller): AuthenticatedHttpUser,
    State(state): State<Arc<MySqlPluginState>>,
    Query(query): Query<AuditLogQuery>,
) -> Response {
    let project_id = match parse_optional_i64_text(query.project_id.as_deref(), "项目 ID") {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let instance_id = match parse_optional_i64_text(query.instance_id.as_deref(), "实例 ID") {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if let Err((status, message)) =
        require_mysql_permission(&state.pool, &caller, "mysql.manage", project_id).await
    {
        return error_response(status, message);
    }
    let page = query.page.unwrap_or(1).max(1);
    let page_size = query.page_size.unwrap_or(20).clamp(1, 100);
    let offset = (page - 1) * page_size;
    let total: i64 = match sqlx::query_scalar(
        "SELECT COUNT(*)
         FROM public.mysql_mysqlauditlog
         WHERE ($1::bigint IS NULL OR project_id = $1)
           AND ($2::bigint IS NULL OR instance_id = $2)",
    )
    .bind(project_id)
    .bind(instance_id)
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
    .bind(project_id)
    .bind(instance_id)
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
        Some(format!(
            "/api/mysql/audit-logs/?page={}&page_size={page_size}",
            page + 1
        ))
    } else {
        None
    };
    let previous = if page > 1 {
        Some(format!(
            "/api/mysql/audit-logs/?page={}&page_size={page_size}",
            page - 1
        ))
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

fn extract_instance_reference(payload: &Value) -> Value {
    payload
        .get("instance_reference")
        .or_else(|| payload.get("instance_id"))
        .or_else(|| payload.get("instance"))
        .or_else(|| payload.get("instance_slug"))
        .cloned()
        .unwrap_or(Value::Null)
}

async fn internal_execute_component(
    _token: VerifiedInternalToken,
    State(state): State<Arc<MySqlPluginState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let inputs = body.get("inputs").cloned().unwrap_or_else(|| json!({}));
    let context = body.get("context").cloned().unwrap_or_else(|| json!({}));
    let caller = match resolve_optional_service_caller(&state.pool, &headers, &context).await {
        Ok(user) => user,
        Err((status, message)) => return error_response(status, message),
    };
    let input_project_id = match parse_optional_i64_value(inputs.get("project_id"), "项目 ID") {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let context_project_id = match parse_optional_i64_value(context.get("project_id"), "项目 ID") {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let project_id = input_project_id.or(context_project_id);
    let max_rows = match parse_optional_usize_value(inputs.get("max_rows"), "max_rows") {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    let sql = inputs.get("sql").and_then(Value::as_str).unwrap_or("");
    let reference = extract_instance_reference(&inputs);
    let instance = match fetch_enabled_instance_by_reference(&state.pool, &reference).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let requested_database = inputs.get("database").and_then(Value::as_str);
    let database = match resolve_effective_database(
        &state.pool,
        caller.as_ref(),
        &instance,
        project_id,
        requested_database,
        "mysql.query",
    )
    .await
    {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };
    if let Some(active_caller) = &caller
        && let Err((status, message)) = assert_instance_database_access(
            &state.pool,
            active_caller,
            &instance,
            &database,
            project_id,
            "mysql.query",
            true,
        )
        .await
    {
        state
            .record_audit(
                Some(&instance),
                project_id,
                Some(active_caller.id),
                "service",
                &database,
                "component.query_readonly",
                sql,
                0,
                0,
                false,
                &message,
            )
            .await;
        return error_response(status, message);
    }
    let params = inputs.get("params");
    match execute_readonly_query(&state, &instance, Some(&database), sql, params, max_rows).await {
        Ok(result) => {
            state
                .record_audit(
                    Some(&instance),
                    project_id,
                    caller.as_ref().map(|user| user.id),
                    "service",
                    &database,
                    "component.query_readonly",
                    sql,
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
                    caller.as_ref().map(|user| user.id),
                    "service",
                    &database,
                    "component.query_readonly",
                    sql,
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

async fn internal_call_mcp(
    AuthenticatedMcpUser(caller): AuthenticatedMcpUser,
    State(state): State<Arc<MySqlPluginState>>,
    Path(tool_name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let arguments = body.get("arguments").cloned().unwrap_or_else(|| json!({}));
    let project_id = match parse_optional_i64_value(arguments.get("project_id"), "项目 ID") {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };

    match tool_name.as_str() {
        "mysql_list_instances" => {
            match query_instance_summaries(&state.pool, Some(&caller), project_id).await {
                Ok(instances) => Json(json!({ "instances": instances })).into_response(),
                Err((status, message)) => error_response(status, message),
            }
        }
        "mysql_list_tables" => {
            let reference = extract_instance_reference(&arguments);
            let instance = match fetch_enabled_instance_by_reference(&state.pool, &reference).await
            {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let requested_database = arguments.get("database").and_then(Value::as_str);
            let database = match resolve_effective_database(
                &state.pool,
                Some(&caller),
                &instance,
                project_id,
                requested_database,
                "mysql.view",
            )
            .await
            {
                Ok(value) => value,
                Err((status, message)) => return error_response(status, message),
            };
            if database.is_empty() {
                return match list_databases_for_caller(&state, &caller, &instance, project_id, false)
                    .await
                {
                    Ok(databases) => Json(json!({
                        "instance": instance.slug,
                        "databases": databases
                    }))
                    .into_response(),
                    Err((status, message)) => error_response(status, message),
                };
            }
            if let Err((status, message)) = assert_instance_database_access(
                &state.pool,
                &caller,
                &instance,
                &database,
                project_id,
                "mysql.view",
                false,
            )
            .await
            {
                return error_response(status, message);
            }
            match list_database_tables(&state, &instance, &database).await {
                Ok(tables) => Json(json!({
                    "instance": instance.slug,
                    "database": database,
                    "tables": tables
                }))
                .into_response(),
                Err((status, message)) => error_response(status, message),
            }
        }
        "mysql_describe_table" => {
            let reference = extract_instance_reference(&arguments);
            let instance = match fetch_enabled_instance_by_reference(&state.pool, &reference).await
            {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let requested_database = arguments.get("database").and_then(Value::as_str);
            let database = match resolve_effective_database(
                &state.pool,
                Some(&caller),
                &instance,
                project_id,
                requested_database,
                "mysql.view",
            )
            .await
            {
                Ok(value) => value,
                Err((status, message)) => return error_response(status, message),
            };
            let table_name = arguments
                .get("table_name")
                .or_else(|| arguments.get("table"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if database.is_empty() || table_name.is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "请同时指定 database 与 table_name。");
            }
            if let Err((status, message)) = assert_instance_database_access(
                &state.pool,
                &caller,
                &instance,
                &database,
                project_id,
                "mysql.view",
                false,
            )
            .await
            {
                return error_response(status, message);
            }
            match describe_database_table(&state, &instance, &database, &table_name).await {
                Ok(columns) => Json(json!({
                    "instance": instance.slug,
                    "database": database,
                    "table": table_name,
                    "table_name": table_name,
                    "columns": columns
                }))
                .into_response(),
                Err((status, message)) => error_response(status, message),
            }
        }
        "mysql_query_readonly" => {
            let reference = extract_instance_reference(&arguments);
            let instance = match fetch_enabled_instance_by_reference(&state.pool, &reference).await
            {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let requested_database = arguments.get("database").and_then(Value::as_str);
            let database = match resolve_effective_database(
                &state.pool,
                Some(&caller),
                &instance,
                project_id,
                requested_database,
                "mysql.query",
            )
            .await
            {
                Ok(value) => value,
                Err((status, message)) => return error_response(status, message),
            };
            let sql = arguments.get("sql").and_then(Value::as_str).unwrap_or("");
            let max_rows = match parse_optional_usize_value(arguments.get("max_rows"), "max_rows") {
                Ok(Some(limit)) => Some(limit),
                Ok(None) => Some(100),
                Err((status, message)) => return error_response(status, message),
            };
            if let Err((status, message)) = assert_instance_database_access(
                &state.pool,
                &caller,
                &instance,
                &database,
                project_id,
                "mysql.query",
                true,
            )
            .await
            {
                state
                    .record_audit(
                        Some(&instance),
                        project_id,
                        Some(caller.id),
                        "mcp",
                        &database,
                        "mcp.query_readonly",
                        sql,
                        0,
                        0,
                        false,
                        &message,
                    )
                    .await;
                return error_response(status, message);
            }
            match execute_readonly_query(&state, &instance, Some(&database), sql, None, max_rows)
                .await
            {
                Ok(result) => {
                    state
                        .record_audit(
                            Some(&instance),
                            project_id,
                            Some(caller.id),
                            "mcp",
                            &database,
                            "mcp.query_readonly",
                            sql,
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
                            Some(caller.id),
                            "mcp",
                            &database,
                            "mcp.query_readonly",
                            sql,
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
        other => error_response(StatusCode::NOT_FOUND, format!("未知 MySQL MCP 工具：{other}")),
    }
}

async fn internal_call_service(
    _token: VerifiedInternalToken,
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
    let Some(target) = resolve_service_dispatch(service_name.as_str(), method) else {
        return error_response(
            StatusCode::NOT_FOUND,
            format!("未知服务调用：{service_name}.{method}"),
        );
    };

    let caller = match resolve_optional_service_caller(&state.pool, &headers, &payload).await {
        Ok(user) => user,
        Err((status, message)) => return error_response(status, message),
    };
    let project_id = match parse_optional_i64_value(payload.get("project_id"), "项目 ID") {
        Ok(value) => value,
        Err((status, message)) => return error_response(status, message),
    };

    match target {
        ServiceDispatchTarget::InstancesList => {
            match query_instance_summaries(&state.pool, caller.as_ref(), project_id).await {
                Ok(items) => Json(Value::Array(items)).into_response(),
                Err((status, message)) => error_response(status, message),
            }
        }
        ServiceDispatchTarget::InstancesGet => {
            let reference = extract_instance_reference(&payload);
            let instance = match fetch_enabled_instance_by_reference(&state.pool, &reference).await
            {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            if let Some(active_caller) = &caller
                && let Err((status, message)) = assert_instance_database_access(
                    &state.pool,
                    active_caller,
                    &instance,
                    "",
                    project_id,
                    "mysql.view",
                    false,
                )
                .await
            {
                return error_response(status, message);
            }
            Json(instance.to_summary_json("")).into_response()
        }
        ServiceDispatchTarget::InstancesListDatabases => {
            let reference = extract_instance_reference(&payload);
            let include_system = payload
                .get("include_system")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let instance = match fetch_enabled_instance_by_reference(&state.pool, &reference).await
            {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let databases = match &caller {
                Some(active_caller) => {
                    match list_databases_for_caller(
                        &state,
                        active_caller,
                        &instance,
                        project_id,
                        include_system,
                    )
                    .await
                    {
                        Ok(items) => items,
                        Err((status, message)) => return error_response(status, message),
                    }
                }
                None => {
                    if let Some(target_project_id) = project_id
                        && let Err((status, message)) =
                            verify_project_exists(&state.pool, target_project_id).await
                    {
                        return error_response(status, message);
                    }
                    match list_server_databases(&state, &instance, include_system).await {
                        Ok(items) => items,
                        Err((status, message)) => return error_response(status, message),
                    }
                }
            };
            Json(json!({
                "instance": instance.slug,
                "databases": databases
            }))
            .into_response()
        }
        ServiceDispatchTarget::InstancesListTables => {
            let reference = extract_instance_reference(&payload);
            let instance = match fetch_enabled_instance_by_reference(&state.pool, &reference).await
            {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let requested_database = payload.get("database").and_then(Value::as_str);
            let database = match resolve_effective_database(
                &state.pool,
                caller.as_ref(),
                &instance,
                project_id,
                requested_database,
                "mysql.view",
            )
            .await
            {
                Ok(value) => value,
                Err((status, message)) => return error_response(status, message),
            };
            if database.is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "请先指定要查看的数据库名称。");
            }
            if let Some(active_caller) = &caller
                && let Err((status, message)) = assert_instance_database_access(
                    &state.pool,
                    active_caller,
                    &instance,
                    &database,
                    project_id,
                    "mysql.view",
                    false,
                )
                .await
            {
                return error_response(status, message);
            }
            match list_database_tables(&state, &instance, &database).await {
                Ok(tables) => Json(json!({
                    "instance": instance.slug,
                    "database": database,
                    "tables": tables
                }))
                .into_response(),
                Err((status, message)) => error_response(status, message),
            }
        }
        ServiceDispatchTarget::InstancesDescribeTable => {
            let reference = extract_instance_reference(&payload);
            let instance = match fetch_enabled_instance_by_reference(&state.pool, &reference).await
            {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let requested_database = payload.get("database").and_then(Value::as_str);
            let database = match resolve_effective_database(
                &state.pool,
                caller.as_ref(),
                &instance,
                project_id,
                requested_database,
                "mysql.view",
            )
            .await
            {
                Ok(value) => value,
                Err((status, message)) => return error_response(status, message),
            };
            let table_name = payload
                .get("table_name")
                .or_else(|| payload.get("table"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if database.is_empty() || table_name.is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "请同时指定 database 与 table_name。");
            }
            if let Some(active_caller) = &caller
                && let Err((status, message)) = assert_instance_database_access(
                    &state.pool,
                    active_caller,
                    &instance,
                    &database,
                    project_id,
                    "mysql.view",
                    false,
                )
                .await
            {
                return error_response(status, message);
            }
            match describe_database_table(&state, &instance, &database, &table_name).await {
                Ok(columns) => Json(json!({
                    "instance": instance.slug,
                    "database": database,
                    "table": table_name,
                    "table_name": table_name,
                    "columns": columns
                }))
                .into_response(),
                Err((status, message)) => error_response(status, message),
            }
        }
        ServiceDispatchTarget::InstancesAssertAccess => {
            let Some(active_caller) = caller else {
                return error_response(
                    StatusCode::UNAUTHORIZED,
                    "assert_access 必须提供有效的调用者身份信息。",
                );
            };
            let action = payload
                .get("action")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or("mysql.view");
            let require_custom_sql = payload
                .get("require_custom_sql")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let reference = extract_instance_reference(&payload);
            let instance = match fetch_enabled_instance_by_reference(&state.pool, &reference).await
            {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let requested_database = payload.get("database").and_then(Value::as_str);
            let effective_database = match resolve_effective_database(
                &state.pool,
                Some(&active_caller),
                &instance,
                project_id,
                requested_database,
                action,
            )
            .await
            {
                Ok(value) => value,
                Err((status, message)) => return error_response(status, message),
            };
            if let Err((status, message)) = assert_instance_database_access(
                &state.pool,
                &active_caller,
                &instance,
                &effective_database,
                project_id,
                action,
                require_custom_sql,
            )
            .await
            {
                return error_response(status, message);
            }
            Json(json!({
                "instance": instance.to_summary_json(""),
                "database": effective_database
            }))
            .into_response()
        }
        ServiceDispatchTarget::QueryExecuteReadonly => {
            let reference = extract_instance_reference(&payload);
            let instance = match fetch_enabled_instance_by_reference(&state.pool, &reference).await
            {
                Ok(record) => record,
                Err((status, message)) => return error_response(status, message),
            };
            let requested_database = payload.get("database").and_then(Value::as_str);
            let effective_database = match resolve_effective_database(
                &state.pool,
                caller.as_ref(),
                &instance,
                project_id,
                requested_database,
                "mysql.query",
            )
            .await
            {
                Ok(value) => value,
                Err((status, message)) => return error_response(status, message),
            };
            let sql = payload.get("sql").and_then(Value::as_str).unwrap_or("");
            let params = payload.get("params");
            let max_rows = match parse_optional_usize_value(payload.get("max_rows"), "max_rows") {
                Ok(value) => value,
                Err((status, message)) => return error_response(status, message),
            };
            let source = payload
                .get("source")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or("service");
            let record_audit = payload
                .get("record_audit")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let require_custom_sql = payload
                .get("require_custom_sql")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            if let Some(active_caller) = &caller
                && let Err((status, message)) = assert_instance_database_access(
                    &state.pool,
                    active_caller,
                    &instance,
                    &effective_database,
                    project_id,
                    "mysql.query",
                    require_custom_sql,
                )
                .await
            {
                if record_audit {
                    state
                        .record_audit(
                            Some(&instance),
                            project_id,
                            Some(active_caller.id),
                            source,
                            &effective_database,
                            "query.readonly",
                            sql,
                            0,
                            0,
                            false,
                            &message,
                        )
                        .await;
                }
                return error_response(status, message);
            }

            match execute_readonly_query(
                &state,
                &instance,
                Some(&effective_database),
                sql,
                params,
                max_rows,
            )
            .await
            {
                Ok(result) => {
                    if record_audit {
                        state
                            .record_audit(
                                Some(&instance),
                                project_id,
                                caller.as_ref().map(|user| user.id),
                                source,
                                &effective_database,
                                "query.readonly",
                                sql,
                                result["row_count"].as_i64().unwrap_or(0) as i32,
                                result["elapsed_ms"].as_i64().unwrap_or(0) as i32,
                                true,
                                "",
                            )
                            .await;
                    }
                    Json(result).into_response()
                }
                Err((status, message)) => {
                    if record_audit {
                        state
                            .record_audit(
                                Some(&instance),
                                project_id,
                                caller.as_ref().map(|user| user.id),
                                source,
                                &effective_database,
                                "query.readonly",
                                sql,
                                0,
                                0,
                                false,
                                &message,
                            )
                            .await;
                    }
                    error_response(status, message)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use axum::body::Body;
    use axum::http::{HeaderValue, Method, Request};
    use chrono::NaiveDate;
    use sqlx::mysql::types::{MySqlTime, MySqlTimeSign};
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt;

    fn sample_caller(id: i64, role: &str, is_superuser: bool) -> AuthenticatedCaller {
        AuthenticatedCaller {
            id,
            username: format!("user_{id}"),
            platform_role: role.to_string(),
            is_superuser,
            is_active: true,
        }
    }

    fn sample_binding(
        project_id: i64,
        allowed_databases: Vec<&str>,
        allow_custom_sql: bool,
    ) -> ProjectBindingAccess {
        ProjectBindingAccess {
            id: project_id * 10,
            project_id,
            instance_id: 1,
            allowed_databases: allowed_databases.into_iter().map(str::to_string).collect(),
            default_database: String::new(),
            allow_custom_sql,
        }
    }

    fn build_test_router(internal_token: &str) -> Router {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://tasknexus:tasknexus@127.0.0.1:5432/tasknexus")
            .unwrap();
        let state = Arc::new(MySqlPluginState::new(
            pool,
            "http://127.0.0.1:18080".to_string(),
            internal_token.to_string(),
        ));
        build_router(state)
    }

    #[test]
    fn validates_readonly_sql_with_comments_and_blocks_mutations() {
        let query = validate_readonly_sql(
            "SELECT id, status FROM orders WHERE note = 'DROP TABLE; DELETE' LIMIT 20;",
        )
        .unwrap();
        assert!(query.starts_with("SELECT id"));

        assert!(validate_readonly_sql("-- leading comment\nSELECT 1").is_ok());
        assert!(validate_readonly_sql("# hash comment\nSHOW TABLES;").is_ok());
        assert!(validate_readonly_sql("/* block\n comment */ SHOW CREATE TABLE orders;").is_ok());
        assert!(validate_readonly_sql("SHOW CHARACTER SET").is_ok());
        assert!(validate_readonly_sql("SHOW DATABASES").is_ok());
        assert!(validate_readonly_sql("DESCRIBE orders").is_ok());
        assert!(validate_readonly_sql("DESC orders").is_ok());
        assert!(validate_readonly_sql("EXPLAIN SELECT * FROM orders").is_ok());
        assert!(validate_readonly_sql("SELECT 'DELETE; DROP' AS note FROM t -- inline").is_ok());
        assert!(validate_readonly_sql("SELECT 1; -- trailing comment").is_ok());
        assert!(validate_readonly_sql("SELECT `update`, `delete`, `set` FROM `order`").is_ok());
        assert!(validate_readonly_sql("WITH cte AS (SELECT 1) SELECT * FROM cte").is_ok());

        let blocked_queries = [
            "",
            "   ",
            "-- only a comment",
            "/* only block comment */",
            "DELETE FROM users WHERE id = 1",
            "-- bypass attempt\nDELETE FROM users",
            "/* bypass */ DROP TABLE users",
            "CREATE TABLE evil (id INT)",
            "SELECT 1; SELECT 2",
            "SELECT 1; DROP TABLE users",
            "SELECT * FROM users FOR UPDATE",
            "SELECT * FROM users FOR SHARE",
            "SELECT * FROM users LOCK IN SHARE MODE",
            "SELECT * INTO OUTFILE '/tmp/dump' FROM users",
            "SELECT 1 /*! ; DROP TABLE users */",
            "/*!50000 DELETE FROM users */",
            "/* unclosed comment SELECT 1",
            "SELECT 'unclosed string",
            "EXPLAIN DELETE FROM users",
            "SET GLOBAL read_only = 0",
        ];
        for blocked in blocked_queries {
            assert!(
                validate_readonly_sql(blocked).is_err(),
                "expected query to be blocked: {blocked}"
            );
        }
        assert_eq!(enforce_row_limit(500, 200).unwrap(), 200);
        assert!(enforce_row_limit(0, 200).is_err());
    }

    #[test]
    fn rewrites_parameterized_sql_safely() {
        let (rewritten, values) = prepare_parameterized_sql(
            "SELECT * FROM gem_battle_query WHERE Status = %s AND Note = '%s' AND Mode = %s -- %s",
            Some(&json!([3, 7])),
        )
        .unwrap();
        assert_eq!(
            rewritten,
            "SELECT * FROM gem_battle_query WHERE Status = ? AND Note = '%s' AND Mode = ? -- %s"
        );
        assert_eq!(values, vec![json!(3), json!(7)]);

        let (native_sql, native_values) = prepare_parameterized_sql(
            "SELECT * FROM demo WHERE id = ? AND label = ?",
            Some(&json!([10, "ok"])),
        )
        .unwrap();
        assert_eq!(native_sql, "SELECT * FROM demo WHERE id = ? AND label = ?");
        assert_eq!(native_values, vec![json!(10), json!("ok")]);

        let (named_sql, named_values) = prepare_parameterized_sql(
            "SELECT * FROM demo WHERE id = %(battle_id)s AND tag = '%(ignored)s' AND mode = %(mode)s",
            Some(&json!({ "battle_id": "b-1", "mode": 2 })),
        )
        .unwrap();
        assert_eq!(
            named_sql,
            "SELECT * FROM demo WHERE id = ? AND tag = '%(ignored)s' AND mode = ?"
        );
        assert_eq!(named_values, vec![json!("b-1"), json!(2)]);

        assert!(
            prepare_parameterized_sql("SELECT * FROM demo WHERE id = %s", Some(&json!([1, 2])))
                .is_err()
        );
        assert!(
            prepare_parameterized_sql(
                "SELECT * FROM demo WHERE id = %(missing)s",
                Some(&json!({ "other": 1 }))
            )
            .is_err()
        );
    }

    #[test]
    fn denies_all_databases_when_allowed_databases_is_empty() {
        let developer = sample_caller(2, "DEVELOPER", false);
        let owner = sample_caller(1, "OWNER", false);
        let empty_binding = sample_binding(10, vec![], true);

        assert!(!match_database_patterns("gem_game", &[]));
        assert!(check_binding_database_access(&empty_binding, "gem_game", false).is_err());
        assert!(check_binding_database_access(&empty_binding, "", true).is_err());
        assert!(check_binding_database_access(&empty_binding, "", false).is_ok());

        let filtered = filter_databases_with_bindings(
            vec!["gem_game".to_string(), "gem_config".to_string()],
            std::slice::from_ref(&empty_binding),
        );
        assert!(filtered.is_empty());

        let denied = authorize_database_access(
            &developer,
            true,
            Some(10),
            std::slice::from_ref(&empty_binding),
            "gem_game",
            false,
        );
        assert_eq!(denied.unwrap_err().0, StatusCode::FORBIDDEN);

        let owner_with_empty_binding = authorize_database_access(
            &owner,
            true,
            Some(10),
            &[empty_binding],
            "gem_game",
            false,
        );
        assert_eq!(owner_with_empty_binding.unwrap_err().0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn enforces_binding_isolation_when_project_id_is_omitted_for_non_owners() {
        let developer = sample_caller(2, "DEVELOPER", false);
        let owner = sample_caller(1, "OWNER", false);
        let gem_binding = sample_binding(10, vec!["gem_*"], true);
        let readonly_binding = sample_binding(11, vec!["analytics_*"], false);

        assert_eq!(
            authorize_database_access(&developer, true, None, &[], "gem_game", false)
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );
        assert!(authorize_database_access(&owner, true, None, &[], "gem_game", false).is_ok());

        assert!(
            authorize_database_access(
                &developer,
                true,
                None,
                std::slice::from_ref(&gem_binding),
                "gem_game",
                true
            )
            .is_ok()
        );
        assert_eq!(
            authorize_database_access(
                &developer,
                true,
                None,
                &[gem_binding],
                "billing_secret",
                true
            )
            .unwrap_err()
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            authorize_database_access(
                &developer,
                true,
                None,
                std::slice::from_ref(&readonly_binding),
                "analytics_prod",
                true
            )
            .unwrap_err()
            .0,
            StatusCode::FORBIDDEN
        );
        assert!(
            authorize_database_access(
                &developer,
                true,
                None,
                &[readonly_binding],
                "analytics_prod",
                false
            )
            .is_ok()
        );
        assert_eq!(
            authorize_database_access(&owner, false, None, &[], "gem_game", false)
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn evaluates_rbac_and_plugin_action_permission_overrides() {
        let reporter = sample_caller(3, "REPORTER", false);
        let developer = sample_caller(2, "DEVELOPER", false);
        let owner = sample_caller(1, "OWNER", false);
        let empty_policy = PluginAccessPolicyRow::default();

        assert!(evaluate_permission_decision(&reporter, "REPORTER", "mysql.view", &empty_policy, None).is_ok());
        assert_eq!(
            evaluate_permission_decision(&reporter, "REPORTER", "mysql.query", &empty_policy, None)
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );
        assert!(evaluate_permission_decision(&developer, "DEVELOPER", "mysql.query", &empty_policy, None).is_ok());
        assert_eq!(
            evaluate_permission_decision(&developer, "DEVELOPER", "mysql.manage", &empty_policy, None)
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );
        assert!(evaluate_permission_decision(&owner, "OWNER", "mysql.manage", &empty_policy, None).is_ok());

        let policy = parse_access_policy(
            &json!(["DEVELOPER", "MAINTAINER"]),
            &json!([99]),
            &json!({
                "mysql.query": {
                    "allowed_roles": ["MAINTAINER"],
                    "allowed_user_ids": [3]
                }
            }),
        );
        assert_eq!(
            evaluate_permission_decision(&reporter, "REPORTER", "mysql.view", &policy, None)
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            evaluate_permission_decision(&developer, "DEVELOPER", "mysql.query", &policy, None)
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );
        assert!(
            evaluate_permission_decision(&developer, "MAINTAINER", "mysql.query", &policy, None)
                .is_ok()
        );
        assert!(
            evaluate_permission_decision(
                &sample_caller(99, "REPORTER", false),
                "REPORTER",
                "mysql.view",
                &policy,
                None
            )
            .is_ok()
        );
    }

    #[test]
    fn decodes_percent_encoded_usernames_and_flexible_project_ids() {
        assert_eq!(decode_header_value("%E6%9E%97%E7%BA%AF%E6%9D%B0"), "林纯杰");
        assert_eq!(decode_header_value("admin"), "admin");
        assert_eq!(decode_header_value("hello%20world"), "hello world");

        assert_eq!(parse_optional_i64_value(Some(&json!(42)), "项目 ID").unwrap(), Some(42));
        assert_eq!(parse_optional_i64_value(Some(&json!("42")), "项目 ID").unwrap(), Some(42));
        assert_eq!(parse_optional_i64_value(Some(&json!("")), "项目 ID").unwrap(), None);
        assert_eq!(parse_optional_i64_value(Some(&Value::Null), "项目 ID").unwrap(), None);
        assert!(parse_optional_i64_value(Some(&json!("not-a-number")), "项目 ID").is_err());
        assert!(parse_optional_i64_value(Some(&json!(true)), "项目 ID").is_err());
    }

    #[test]
    fn decodes_mysql_values_without_placeholders() {
        assert_eq!(decode_decimal_text("5.00"), json!(5));
        assert_eq!(decode_decimal_text("-12.000"), json!(-12));
        assert_eq!(decode_decimal_text("12.50"), json!(12.5));
        assert_eq!(
            decode_decimal_text("123456789012345678901234567890.00"),
            json!("123456789012345678901234567890.00")
        );

        let datetime = NaiveDate::from_ymd_opt(2026, 12, 21)
            .unwrap()
            .and_hms_opt(10, 5, 9)
            .unwrap();
        assert_eq!(format_naive_datetime(datetime), "2026-12-21 10:05:09");
        let datetime_micro = NaiveDate::from_ymd_opt(2026, 12, 21)
            .unwrap()
            .and_hms_micro_opt(10, 5, 9, 123456)
            .unwrap();
        assert_eq!(
            format_naive_datetime(datetime_micro),
            "2026-12-21 10:05:09.123456"
        );
        assert_eq!(
            format_naive_date(NaiveDate::from_ymd_opt(2026, 12, 21).unwrap()),
            "2026-12-21"
        );

        let positive_time = MySqlTime::new(MySqlTimeSign::Positive, 9, 5, 3, 0).unwrap();
        assert_eq!(format_mysql_time(&positive_time), "09:05:03");
        let negative_time = MySqlTime::new(MySqlTimeSign::Negative, 123, 45, 56, 890011).unwrap();
        assert_eq!(format_mysql_time(&negative_time), "-123:45:56.890011");

        assert_eq!(decode_bit_bytes(&[0b0000_0101]), json!(5u64));
        assert_eq!(decode_bit_bytes(&[0x01, 0x00]), json!(256u64));

        assert_eq!(encode_binary_base64(&[0x00, 0xFF, 0x10]), json!("base64:AP8Q"));
        assert_eq!(decode_bytes_utf8_or_base64(b"hello"), json!("hello"));
        assert_eq!(
            decode_bytes_utf8_or_base64(&[0xFF, 0xFE]),
            json!("base64://4=")
        );
    }

    #[test]
    fn resolves_all_cross_plugin_service_methods() {
        assert_eq!(
            resolve_service_dispatch("mysql.instances", "list_instances"),
            Some(ServiceDispatchTarget::InstancesList)
        );
        assert_eq!(
            resolve_service_dispatch("mysql.instances", "get_instance"),
            Some(ServiceDispatchTarget::InstancesGet)
        );
        assert_eq!(
            resolve_service_dispatch("mysql.instances", "list_databases"),
            Some(ServiceDispatchTarget::InstancesListDatabases)
        );
        assert_eq!(
            resolve_service_dispatch("mysql.instances", "list_tables"),
            Some(ServiceDispatchTarget::InstancesListTables)
        );
        assert_eq!(
            resolve_service_dispatch("mysql.instances", "describe_table"),
            Some(ServiceDispatchTarget::InstancesDescribeTable)
        );
        assert_eq!(
            resolve_service_dispatch("mysql.instances", "assert_access"),
            Some(ServiceDispatchTarget::InstancesAssertAccess)
        );
        assert_eq!(
            resolve_service_dispatch("mysql.instances", "query_readonly"),
            Some(ServiceDispatchTarget::QueryExecuteReadonly)
        );
        assert_eq!(
            resolve_service_dispatch("mysql.query", "execute_readonly"),
            Some(ServiceDispatchTarget::QueryExecuteReadonly)
        );
        assert_eq!(
            resolve_service_dispatch("mysql.query", "query_readonly"),
            Some(ServiceDispatchTarget::QueryExecuteReadonly)
        );
        assert_eq!(
            resolve_service_dispatch("mysql.instances", "drop_database"),
            None
        );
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

    #[tokio::test]
    async fn enforces_fail_closed_auth_and_internal_tokens_on_router() {
        let router = build_test_router("secret-internal-token");

        let health_response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/_internal/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health_response.status(), StatusCode::OK);

        let protected_internal_routes = [
            (Method::GET, "/_internal/manifest", Body::empty()),
            (Method::POST, "/_internal/hooks/startup", Body::from("{}")),
            (Method::GET, "/_internal/cleanup/providers", Body::empty()),
            (Method::POST, "/_internal/cleanup/preview", Body::from("{}")),
            (Method::POST, "/_internal/cleanup/run", Body::from("{}")),
            (
                Method::POST,
                "/_internal/components/mysql_query_readonly/execute",
                Body::from("{}"),
            ),
            (
                Method::POST,
                "/_internal/mcp/mysql_query_readonly/call",
                Body::from("{}"),
            ),
            (
                Method::POST,
                "/_internal/services/mysql.instances/call",
                Body::from(r#"{"method":"list_tables","payload":{}}"#),
            ),
        ];

        for (method, path, body) in protected_internal_routes {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header("content-type", "application/json")
                        .body(body)
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "expected 401 without internal token on {path}"
            );
        }

        let empty_token_router = build_test_router("");
        let empty_token_response = empty_token_router
            .oneshot(
                Request::builder()
                    .uri("/_internal/cleanup/providers")
                    .header("x-tasknexus-plugin-token", "anything")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(empty_token_response.status(), StatusCode::UNAUTHORIZED);

        let providers_response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/_internal/cleanup/providers")
                    .header("x-tasknexus-plugin-token", "secret-internal-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(providers_response.status(), StatusCode::OK);
        let providers_bytes = axum::body::to_bytes(providers_response.into_body(), 1024 * 64)
            .await
            .unwrap();
        let providers_json: Value = serde_json::from_slice(&providers_bytes).unwrap();
        assert_eq!(providers_json["plugin_id"], json!("mysql"));
        assert_eq!(providers_json["providers"][0]["key"], json!("audit_logs"));

        let unknown_cleanup_provider = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/_internal/cleanup/preview")
                    .header("content-type", "application/json")
                    .header("x-tasknexus-plugin-token", "secret-internal-token")
                    .body(Body::from(r#"{"provider_key":"nonexistent"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unknown_cleanup_provider.status(), StatusCode::NOT_FOUND);

        let disabled_cleanup_preview = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/_internal/cleanup/preview")
                    .header("content-type", "application/json")
                    .header("x-tasknexus-plugin-token", "secret-internal-token")
                    .body(Body::from(
                        r#"{"rules":{"audit_logs":{"enabled":false,"retention_days":30}}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disabled_cleanup_preview.status(), StatusCode::OK);
        let disabled_bytes = axum::body::to_bytes(disabled_cleanup_preview.into_body(), 1024 * 64)
            .await
            .unwrap();
        let disabled_json: Value = serde_json::from_slice(&disabled_bytes).unwrap();
        assert_eq!(disabled_json["deleted_count"], json!(0));
        assert_eq!(disabled_json["detail"]["enabled"], json!(false));

        let manifest_response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/_internal/manifest")
                    .header("x-tasknexus-plugin-token", "secret-internal-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(manifest_response.status(), StatusCode::OK);
        let manifest_bytes = axum::body::to_bytes(manifest_response.into_body(), 1024 * 64)
            .await
            .unwrap();
        let manifest_json: Value = serde_json::from_slice(&manifest_bytes).unwrap();
        assert_eq!(manifest_json["permission_groups"][0]["key"], json!("mysql"));
        assert_eq!(
            manifest_json["cleanup_providers"][0]["key"],
            json!("audit_logs")
        );
        assert_eq!(
            manifest_json["mcp_tools"][0]["input_schema"]["properties"]["project_id"]["type"],
            json!("integer")
        );

        let mcp_without_user = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/_internal/mcp/mysql_query_readonly/call")
                    .header("content-type", "application/json")
                    .header("x-tasknexus-plugin-token", "secret-internal-token")
                    .body(Body::from(r#"{"arguments":{"sql":"SELECT 1"}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mcp_without_user.status(), StatusCode::UNAUTHORIZED);

        let assert_access_without_user = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/_internal/services/mysql.instances/call")
                    .header("content-type", "application/json")
                    .header("x-tasknexus-plugin-token", "secret-internal-token")
                    .body(Body::from(
                        r#"{"method":"assert_access","payload":{"instance_id":1}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(assert_access_without_user.status(), StatusCode::UNAUTHORIZED);

        let unknown_service_method = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/_internal/services/mysql.instances/call")
                    .header("content-type", "application/json")
                    .header("x-tasknexus-plugin-token", "secret-internal-token")
                    .body(Body::from(r#"{"method":"unknown_op","payload":{}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unknown_service_method.status(), StatusCode::NOT_FOUND);

        let http_routes_without_user = [
            (Method::GET, "/api/mysql/instances", Body::empty()),
            (Method::POST, "/api/mysql/instances", Body::from("{}")),
            (Method::GET, "/api/mysql/instances/1", Body::empty()),
            (Method::PATCH, "/api/mysql/instances/1", Body::from("{}")),
            (Method::DELETE, "/api/mysql/instances/1", Body::empty()),
            (Method::POST, "/api/mysql/instances/1/test", Body::empty()),
            (Method::GET, "/api/mysql/instances/1/databases", Body::empty()),
            (Method::GET, "/api/mysql/instances/1/tables", Body::empty()),
            (
                Method::GET,
                "/api/mysql/instances/1/tables/users/columns",
                Body::empty(),
            ),
            (
                Method::POST,
                "/api/mysql/instances/1/query",
                Body::from(r#"{"sql":"SELECT 1"}"#),
            ),
            (Method::GET, "/api/mysql/bindings", Body::empty()),
            (Method::POST, "/api/mysql/bindings", Body::from("{}")),
            (Method::PATCH, "/api/mysql/bindings/1", Body::from("{}")),
            (Method::DELETE, "/api/mysql/bindings/1", Body::empty()),
            (Method::GET, "/api/mysql/audit-logs", Body::empty()),
        ];

        for (method, path, body) in http_routes_without_user {
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .header("content-type", "application/json")
                .body(body)
                .unwrap();
            request.headers_mut().insert(
                "x-tasknexus-plugin-token",
                HeaderValue::from_static("secret-internal-token"),
            );
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "expected 401 without x-tasknexus-user-id on {path}"
            );
        }
    }
}
