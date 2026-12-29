use std::sync::Arc;

use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::auth::{PLUGIN_ID, VerifiedInternalToken};
use crate::{MySqlPluginState, error_response};

pub const AUDIT_LOGS_PROVIDER_KEY: &str = "audit_logs";
pub const DEFAULT_RETENTION_DAYS: i64 = 90;
pub const MIN_RETENTION_DAYS: i64 = 7;
pub const MAX_RETENTION_DAYS: i64 = 3650;
pub const DEFAULT_BATCH_SIZE: usize = 200;
pub const DEFAULT_MAX_ITEMS: i64 = 5000;

pub fn cleanup_provider_descriptors() -> Value {
    json!([
        {
            "key": AUDIT_LOGS_PROVIDER_KEY,
            "name_zh": "MySQL 查询审计日志",
            "name_en": "MySQL Query Audit Logs",
            "description_zh": "清理超过保留天数的控制台、跨插件与 MCP 只读 SQL 查询审计记录。",
            "description_en": "Delete MySQL read-only query audit logs past retention.",
            "default_enabled": true,
            "default_retention_days": DEFAULT_RETENTION_DAYS,
            "min_retention_days": MIN_RETENTION_DAYS,
            "max_retention_days": MAX_RETENTION_DAYS,
            "supports_keep_min": false,
            "default_keep_min": 0,
            "min_keep_min": 0,
            "max_keep_min": 10000,
            "keep_min_label_zh": "",
            "keep_min_label_en": "",
            "guard_note_zh": "仅清理历史查询审计日志，不影响数据库实例凭据与项目库白名单。",
            "guard_note_en": "Only deletes historical query audit logs; instances and bindings remain untouched."
        }
    ])
}

pub fn resolve_cleanup_provider_key(payload: &Value) -> Result<&'static str, (StatusCode, String)> {
    let selected = payload
        .get("provider_key")
        .or_else(|| payload.get("provider"))
        .or_else(|| payload.get("key"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(AUDIT_LOGS_PROVIDER_KEY);
    if selected != AUDIT_LOGS_PROVIDER_KEY {
        return Err((
            StatusCode::NOT_FOUND,
            format!("未知的 MySQL 数据清理提供器：{selected}"),
        ));
    }
    Ok(AUDIT_LOGS_PROVIDER_KEY)
}

fn extract_cleanup_retention_days(payload: &Value) -> i64 {
    payload
        .get("retention_days")
        .and_then(Value::as_i64)
        .or_else(|| {
            payload
                .get("rules")
                .and_then(|rules| rules.get(AUDIT_LOGS_PROVIDER_KEY))
                .and_then(|entry| entry.get("retention_days"))
                .and_then(Value::as_i64)
        })
        .unwrap_or(DEFAULT_RETENTION_DAYS)
        .clamp(MIN_RETENTION_DAYS, MAX_RETENTION_DAYS)
}

fn extract_cleanup_keep_min(payload: &Value) -> i64 {
    payload
        .get("keep_min")
        .and_then(Value::as_i64)
        .or_else(|| {
            payload
                .get("rules")
                .and_then(|rules| rules.get(AUDIT_LOGS_PROVIDER_KEY))
                .and_then(|entry| entry.get("keep_min"))
                .and_then(Value::as_i64)
        })
        .unwrap_or(0)
        .max(0)
}

fn is_audit_logs_rule_enabled(payload: &Value) -> bool {
    payload
        .get("rules")
        .and_then(|rules| rules.get(AUDIT_LOGS_PROVIDER_KEY))
        .and_then(|entry| entry.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(true)
}

async fn select_expired_audit_log_ids(
    pool: &PgPool,
    retention_days: i64,
    keep_min: i64,
    max_items: i64,
) -> Result<Vec<i64>, (StatusCode, String)> {
    let effective_days = retention_days.clamp(MIN_RETENTION_DAYS, MAX_RETENTION_DAYS) as i32;
    let effective_keep_min = keep_min.max(0);
    let effective_max_items = max_items.clamp(1, 100_000);

    let candidate_ids: Vec<i64> = if effective_keep_min > 0 {
        sqlx::query_scalar(
            "WITH kept AS (
                SELECT id FROM public.mysql_mysqlauditlog
                ORDER BY created_at DESC, id DESC
                LIMIT $2
             )
             SELECT l.id::bigint
             FROM public.mysql_mysqlauditlog l
             WHERE l.created_at < NOW() - make_interval(days => $1)
               AND NOT EXISTS (SELECT 1 FROM kept k WHERE k.id = l.id)
             ORDER BY l.created_at ASC, l.id ASC
             LIMIT $3",
        )
        .bind(effective_days)
        .bind(effective_keep_min)
        .bind(effective_max_items)
        .fetch_all(pool)
        .await
    } else {
        sqlx::query_scalar(
            "SELECT id::bigint
             FROM public.mysql_mysqlauditlog
             WHERE created_at < NOW() - make_interval(days => $1)
             ORDER BY created_at ASC, id ASC
             LIMIT $2",
        )
        .bind(effective_days)
        .bind(effective_max_items)
        .fetch_all(pool)
        .await
    }
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询待清理的 MySQL 审计日志失败：{error}"),
        )
    })?;
    Ok(candidate_ids)
}

pub async fn internal_cleanup_providers(_token: VerifiedInternalToken) -> Response {
    Json(json!({
        "plugin_id": PLUGIN_ID,
        "providers": cleanup_provider_descriptors()
    }))
    .into_response()
}

pub async fn internal_cleanup_preview(
    _token: VerifiedInternalToken,
    State(state): State<Arc<MySqlPluginState>>,
    Json(payload): Json<Value>,
) -> Response {
    let provider_key = match resolve_cleanup_provider_key(&payload) {
        Ok(key) => key,
        Err((status, message)) => return error_response(status, message),
    };
    let retention_days = extract_cleanup_retention_days(&payload);
    let keep_min = extract_cleanup_keep_min(&payload);
    let max_items = payload
        .get("max_items")
        .and_then(Value::as_i64)
        .unwrap_or(DEFAULT_MAX_ITEMS)
        .clamp(1, 100_000);

    if !is_audit_logs_rule_enabled(&payload) {
        return Json(json!({
            "plugin_id": PLUGIN_ID,
            "provider_key": provider_key,
            "deleted_count": 0,
            "freed_bytes": 0,
            "skipped_count": 0,
            "detail": {
                "enabled": false,
                "retention_days": retention_days,
                "keep_min": keep_min,
                "max_items": max_items
            }
        }))
        .into_response();
    }

    let candidate_ids = match select_expired_audit_log_ids(
        &state.pool,
        retention_days,
        keep_min,
        max_items,
    )
    .await
    {
        Ok(ids) => ids,
        Err((status, message)) => return error_response(status, message),
    };
    Json(json!({
        "plugin_id": PLUGIN_ID,
        "provider_key": provider_key,
        "deleted_count": candidate_ids.len(),
        "freed_bytes": 0,
        "skipped_count": 0,
        "detail": {
            "retention_days": retention_days,
            "keep_min": keep_min,
            "max_items": max_items
        }
    }))
    .into_response()
}

pub async fn internal_cleanup_run(
    _token: VerifiedInternalToken,
    State(state): State<Arc<MySqlPluginState>>,
    Json(payload): Json<Value>,
) -> Response {
    let provider_key = match resolve_cleanup_provider_key(&payload) {
        Ok(key) => key,
        Err((status, message)) => return error_response(status, message),
    };
    let retention_days = extract_cleanup_retention_days(&payload);
    let keep_min = extract_cleanup_keep_min(&payload);
    let batch_size = payload
        .get("batch_size")
        .and_then(Value::as_i64)
        .unwrap_or(DEFAULT_BATCH_SIZE as i64)
        .clamp(1, 5000) as usize;
    let max_items = payload
        .get("max_items")
        .and_then(Value::as_i64)
        .unwrap_or(DEFAULT_MAX_ITEMS)
        .clamp(1, 100_000);

    if !is_audit_logs_rule_enabled(&payload) {
        return Json(json!({
            "plugin_id": PLUGIN_ID,
            "provider_key": provider_key,
            "status": "SUCCEEDED",
            "deleted_count": 0,
            "freed_bytes": 0,
            "skipped_count": 0,
            "detail": {
                "enabled": false,
                "retention_days": retention_days,
                "keep_min": keep_min,
                "batch_size": batch_size,
                "max_items": max_items
            }
        }))
        .into_response();
    }

    let candidate_ids = match select_expired_audit_log_ids(
        &state.pool,
        retention_days,
        keep_min,
        max_items,
    )
    .await
    {
        Ok(ids) => ids,
        Err((status, message)) => return error_response(status, message),
    };

    let mut deleted_count = 0usize;
    for chunk in candidate_ids.chunks(batch_size) {
        let mut transaction = match state.pool.begin().await {
            Ok(active_transaction) => active_transaction,
            Err(error) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("开启审计日志清理事务失败：{error}"),
                );
            }
        };
        let execution = match sqlx::query("DELETE FROM public.mysql_mysqlauditlog WHERE id = ANY($1)")
            .bind(chunk)
            .execute(&mut *transaction)
            .await
        {
            Ok(done) => done,
            Err(error) => {
                return error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("批量删除过期 MySQL 审计日志失败：{error}"),
                );
            }
        };
        if let Err(error) = transaction.commit().await {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("提交审计日志清理事务失败：{error}"),
            );
        }
        deleted_count += execution.rows_affected() as usize;
    }

    Json(json!({
        "plugin_id": PLUGIN_ID,
        "provider_key": provider_key,
        "status": "SUCCEEDED",
        "deleted_count": deleted_count,
        "freed_bytes": 0,
        "skipped_count": 0,
        "detail": {
            "retention_days": retention_days,
            "keep_min": keep_min,
            "batch_size": batch_size,
            "max_items": max_items
        }
    }))
    .into_response()
}
