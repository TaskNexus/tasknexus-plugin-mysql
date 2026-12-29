use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::http::{HeaderMap, StatusCode, request::Parts};
use axum::response::Response;
use percent_encoding::percent_decode_str;
use serde_json::Value;
use sqlx::{PgPool, Row};

use crate::{MySqlInstanceRow, MySqlPluginState, error_response};

pub struct VerifiedInternalToken;

impl FromRequestParts<Arc<MySqlPluginState>> for VerifiedInternalToken {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<MySqlPluginState>,
    ) -> Result<Self, Self::Rejection> {
        verify_internal_token(&parts.headers, &state.internal_token)
            .map(|()| Self)
            .map_err(|(status, message)| error_response(status, message))
    }
}

pub struct AuthenticatedHttpUser(pub AuthenticatedCaller);

impl FromRequestParts<Arc<MySqlPluginState>> for AuthenticatedHttpUser {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<MySqlPluginState>,
    ) -> Result<Self, Self::Rejection> {
        authenticate_http_request(&state.pool, &parts.headers, &state.internal_token)
            .await
            .map(Self)
            .map_err(|(status, message)| error_response(status, message))
    }
}

pub struct AuthenticatedMcpUser(pub AuthenticatedCaller);

impl FromRequestParts<Arc<MySqlPluginState>> for AuthenticatedMcpUser {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<MySqlPluginState>,
    ) -> Result<Self, Self::Rejection> {
        authenticate_mcp_request(&state.pool, &parts.headers, &state.internal_token)
            .await
            .map(Self)
            .map_err(|(status, message)| error_response(status, message))
    }
}

pub const PLUGIN_ID: &str = "mysql";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedCaller {
    pub id: i64,
    pub username: String,
    pub platform_role: String,
    pub is_superuser: bool,
    pub is_active: bool,
}

impl AuthenticatedCaller {
    pub fn is_platform_owner(&self) -> bool {
        self.is_superuser
            || matches!(
                self.platform_role.trim().to_ascii_uppercase().as_str(),
                "OWNER" | "SUPER_ADMIN" | "SUPERADMIN"
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectBindingAccess {
    pub id: i64,
    pub project_id: i64,
    pub instance_id: i64,
    pub allowed_databases: Vec<String>,
    pub default_database: String,
    pub allow_custom_sql: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginActionRule {
    pub allowed_roles: Vec<String>,
    pub allowed_user_ids: HashSet<i64>,
}

impl PluginActionRule {
    pub fn is_configured(&self) -> bool {
        !self.allowed_roles.is_empty() || !self.allowed_user_ids.is_empty()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginAccessPolicyRow {
    pub allowed_roles: Vec<String>,
    pub allowed_user_ids: HashSet<i64>,
    pub action_permissions: HashMap<String, PluginActionRule>,
}

pub fn decode_header_value(raw: &str) -> String {
    percent_decode_str(raw.trim()).decode_utf8_lossy().into_owned()
}

pub fn constant_time_equals(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (&left_byte, &right_byte) in left.iter().zip(right.iter()) {
        difference |= left_byte ^ right_byte;
    }
    difference == 0
}

pub fn verify_internal_token(
    headers: &HeaderMap,
    expected_token: &str,
) -> Result<(), (StatusCode, String)> {
    let expected = expected_token.trim();
    if expected.is_empty() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "未配置插件内部鉴权令牌，拒绝访问内部接口。".to_string(),
        ));
    }
    let provided = headers
        .get("x-tasknexus-plugin-token")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if provided.is_empty() || !constant_time_equals(provided.as_bytes(), expected.as_bytes()) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "插件内部鉴权令牌缺失或校验失败。".to_string(),
        ));
    }
    Ok(())
}

pub fn verify_proxy_token_if_configured(
    headers: &HeaderMap,
    expected_token: &str,
) -> Result<(), (StatusCode, String)> {
    if expected_token.trim().is_empty() {
        return Ok(());
    }
    verify_internal_token(headers, expected_token)
}

pub fn extract_header_user_id(headers: &HeaderMap) -> Option<i64> {
    headers
        .get("x-tasknexus-user-id")
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.trim().parse::<i64>().ok())
        .filter(|user_id| *user_id > 0)
}

pub fn extract_header_username(headers: &HeaderMap) -> String {
    headers
        .get("x-tasknexus-username")
        .and_then(|value| value.to_str().ok())
        .map(decode_header_value)
        .unwrap_or_default()
}

pub fn parse_optional_i64_value(
    value: Option<&Value>,
    field_label: &str,
) -> Result<Option<i64>, (StatusCode, String)> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number
            .as_i64()
            .map(Some)
            .ok_or_else(|| (StatusCode::BAD_REQUEST, format!("{field_label}格式不正确。"))),
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            trimmed
                .parse::<i64>()
                .map(Some)
                .map_err(|_| (StatusCode::BAD_REQUEST, format!("{field_label}格式不正确。")))
        }
        Some(_) => Err((StatusCode::BAD_REQUEST, format!("{field_label}格式不正确。"))),
    }
}

pub fn parse_optional_i64_text(
    raw: Option<&str>,
    field_label: &str,
) -> Result<Option<i64>, (StatusCode, String)> {
    let Some(text) = raw else {
        return Ok(None);
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    trimmed
        .parse::<i64>()
        .map(Some)
        .map_err(|_| (StatusCode::BAD_REQUEST, format!("{field_label}格式不正确。")))
}

pub fn parse_optional_usize_value(
    value: Option<&Value>,
    field_label: &str,
) -> Result<Option<usize>, (StatusCode, String)> {
    match parse_optional_i64_value(value, field_label)? {
        None => Ok(None),
        Some(number) if number > 0 => Ok(Some(number as usize)),
        Some(_) => Err((
            StatusCode::BAD_REQUEST,
            format!("{field_label}必须是正整数。"),
        )),
    }
}

pub async fn load_active_caller(
    pool: &PgPool,
    user_id: i64,
    header_username: &str,
) -> Result<AuthenticatedCaller, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT id::bigint AS id,
                username,
                COALESCE(platform_role, 'REPORTER') AS platform_role,
                is_superuser,
                is_active
         FROM public.users_user
         WHERE id = $1
         LIMIT 1",
    )
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询用户身份信息失败：{error}"),
        )
    })?
    .ok_or_else(|| (StatusCode::UNAUTHORIZED, "认证用户不存在或已失效。".to_string()))?;

    let is_active: bool = row.try_get("is_active").unwrap_or(false);
    if !is_active {
        return Err((StatusCode::UNAUTHORIZED, "当前用户已被禁用。".to_string()));
    }

    let database_username: String = row.try_get("username").unwrap_or_default();
    let username = if !header_username.trim().is_empty() {
        header_username.trim().to_string()
    } else {
        database_username
    };
    let platform_role: String = row
        .try_get("platform_role")
        .unwrap_or_else(|_| "REPORTER".to_string());
    let is_superuser: bool = row.try_get("is_superuser").unwrap_or(false);

    Ok(AuthenticatedCaller {
        id: row.try_get("id").unwrap_or(user_id),
        username,
        platform_role: platform_role.trim().to_ascii_uppercase(),
        is_superuser,
        is_active,
    })
}

pub async fn authenticate_http_request(
    pool: &PgPool,
    headers: &HeaderMap,
    expected_token: &str,
) -> Result<AuthenticatedCaller, (StatusCode, String)> {
    verify_proxy_token_if_configured(headers, expected_token)?;
    let user_id = extract_header_user_id(headers).ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            "未认证或缺少用户身份请求头 x-tasknexus-user-id。".to_string(),
        )
    })?;
    let header_username = extract_header_username(headers);
    load_active_caller(pool, user_id, &header_username).await
}

pub async fn authenticate_mcp_request(
    pool: &PgPool,
    headers: &HeaderMap,
    expected_token: &str,
) -> Result<AuthenticatedCaller, (StatusCode, String)> {
    verify_internal_token(headers, expected_token)?;
    let user_id = extract_header_user_id(headers).ok_or_else(|| {
        (
            StatusCode::UNAUTHORIZED,
            "MCP 调用缺少用户身份请求头 x-tasknexus-user-id。".to_string(),
        )
    })?;
    let header_username = extract_header_username(headers);
    load_active_caller(pool, user_id, &header_username).await
}

pub async fn resolve_optional_service_caller(
    pool: &PgPool,
    headers: &HeaderMap,
    payload: &Value,
) -> Result<Option<AuthenticatedCaller>, (StatusCode, String)> {
    if let Some(user_id) = extract_header_user_id(headers) {
        let header_username = extract_header_username(headers);
        return load_active_caller(pool, user_id, &header_username)
            .await
            .map(Some);
    }
    if let Some(user_id) = parse_optional_i64_value(payload.get("user_id"), "用户 ID")? {
        if user_id <= 0 {
            return Err((StatusCode::UNAUTHORIZED, "无效的用户身份标识。".to_string()));
        }
        let header_username = extract_header_username(headers);
        return load_active_caller(pool, user_id, &header_username)
            .await
            .map(Some);
    }
    Ok(None)
}

pub fn default_required_role(action: &str) -> Option<&'static str> {
    match action {
        "mysql.view" => Some("REPORTER"),
        "mysql.query" => Some("DEVELOPER"),
        "mysql.manage" => Some("OWNER"),
        _ => None,
    }
}

pub fn role_rank(role: &str) -> i32 {
    match role.trim().to_ascii_uppercase().as_str() {
        "REPORTER" => 0,
        "DEVELOPER" | "MEMBER" => 1,
        "MAINTAINER" | "ADMIN" => 2,
        "OWNER" | "SUPER_ADMIN" | "SUPERADMIN" => 3,
        _ => -1,
    }
}

pub fn parse_role_list(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(|role| role.trim().to_ascii_uppercase())
                .filter(|role| !role.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub fn parse_user_id_set(value: &Value) -> HashSet<i64> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|entry| {
                    entry
                        .as_i64()
                        .or_else(|| entry.as_str().and_then(|text| text.trim().parse::<i64>().ok()))
                })
                .filter(|user_id| *user_id > 0)
                .collect()
        })
        .unwrap_or_default()
}

pub fn parse_access_policy(
    allowed_roles: &Value,
    allowed_user_ids: &Value,
    action_permissions: &Value,
) -> PluginAccessPolicyRow {
    let mut rules = HashMap::new();
    if let Some(entries) = action_permissions.as_object() {
        for (action_key, rule_value) in entries {
            if let Some(rule_object) = rule_value.as_object() {
                let rule = PluginActionRule {
                    allowed_roles: rule_object
                        .get("allowed_roles")
                        .map(parse_role_list)
                        .unwrap_or_default(),
                    allowed_user_ids: rule_object
                        .get("allowed_user_ids")
                        .map(parse_user_id_set)
                        .unwrap_or_default(),
                };
                if rule.is_configured() {
                    rules.insert(action_key.trim().to_string(), rule);
                }
            }
        }
    }
    PluginAccessPolicyRow {
        allowed_roles: parse_role_list(allowed_roles),
        allowed_user_ids: parse_user_id_set(allowed_user_ids),
        action_permissions: rules,
    }
}

pub fn evaluate_plugin_access(
    caller: &AuthenticatedCaller,
    policy: &PluginAccessPolicyRow,
) -> bool {
    if !caller.is_active {
        return false;
    }
    if caller.is_platform_owner() {
        return true;
    }
    let plugin_restricted =
        !policy.allowed_roles.is_empty() || !policy.allowed_user_ids.is_empty();
    if !plugin_restricted {
        return true;
    }
    if policy.allowed_user_ids.contains(&caller.id) {
        return true;
    }
    policy
        .allowed_roles
        .iter()
        .any(|role| role.eq_ignore_ascii_case(&caller.platform_role))
}

pub fn evaluate_permission_decision(
    caller: &AuthenticatedCaller,
    effective_role: &str,
    action: &str,
    policy: &PluginAccessPolicyRow,
    platform_matrix_override: Option<&str>,
) -> Result<(), (StatusCode, String)> {
    if !caller.is_active {
        return Err((StatusCode::UNAUTHORIZED, "当前用户已被禁用。".to_string()));
    }
    if caller.is_platform_owner() {
        return Ok(());
    }
    if !evaluate_plugin_access(caller, policy) {
        return Err((
            StatusCode::FORBIDDEN,
            "当前用户无权访问 MySQL 插件。".to_string(),
        ));
    }

    if let Some(action_rule) = policy.action_permissions.get(action)
        && action_rule.is_configured()
    {
        let user_allowed = action_rule.allowed_user_ids.contains(&caller.id);
        let role_allowed = action_rule
            .allowed_roles
            .iter()
            .any(|role| role.eq_ignore_ascii_case(effective_role));
        if user_allowed || role_allowed {
            return Ok(());
        }
        return Err((
            StatusCode::FORBIDDEN,
            format!("无权执行操作：{action}。"),
        ));
    }

    let required_role = platform_matrix_override
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| default_required_role(action))
        .ok_or_else(|| {
            (
                StatusCode::FORBIDDEN,
                format!("未知的 MySQL 操作权限：{action}。"),
            )
        })?;

    if role_rank(effective_role) >= role_rank(required_role) {
        return Ok(());
    }

    Err((
        StatusCode::FORBIDDEN,
        format!("权限不足，执行 {action} 需要至少 {required_role} 角色。"),
    ))
}

pub async fn verify_project_exists(
    pool: &PgPool,
    project_id: i64,
) -> Result<(), (StatusCode, String)> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM public.projects_project WHERE id = $1)",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("校验项目存在性失败：{error}"),
        )
    })?;
    if !exists {
        return Err((StatusCode::NOT_FOUND, "指定的项目不存在。".to_string()));
    }
    Ok(())
}

pub async fn load_plugin_access_policy(
    pool: &PgPool,
) -> Result<PluginAccessPolicyRow, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT allowed_roles, allowed_user_ids, action_permissions
         FROM public.plugin_system_installedplugin
         WHERE plugin_id = $1
         LIMIT 1",
    )
    .bind(PLUGIN_ID)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询 MySQL 插件访问策略失败：{error}"),
        )
    })?;

    Ok(match row {
        Some(record) => {
            let allowed_roles: Value = record
                .try_get("allowed_roles")
                .unwrap_or_else(|_| Value::Array(Vec::new()));
            let allowed_user_ids: Value = record
                .try_get("allowed_user_ids")
                .unwrap_or_else(|_| Value::Array(Vec::new()));
            let action_permissions: Value = record
                .try_get("action_permissions")
                .unwrap_or_else(|_| Value::Object(Default::default()));
            parse_access_policy(&allowed_roles, &allowed_user_ids, &action_permissions)
        }
        None => PluginAccessPolicyRow::default(),
    })
}

pub async fn load_platform_matrix_override(
    pool: &PgPool,
    action: &str,
) -> Result<Option<String>, (StatusCode, String)> {
    let config: Option<Value> = sqlx::query_scalar(
        "SELECT config FROM public.platform_config_platformconfig ORDER BY id ASC LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询平台权限矩阵失败：{error}"),
        )
    })?;
    Ok(config
        .as_ref()
        .and_then(|value| value.pointer(&format!("/permission_matrix/{action}")))
        .and_then(Value::as_str)
        .map(|role| role.trim().to_ascii_uppercase())
        .filter(|role| !role.is_empty()))
}

pub async fn require_mysql_permission(
    pool: &PgPool,
    caller: &AuthenticatedCaller,
    action: &str,
    project_id: Option<i64>,
) -> Result<(), (StatusCode, String)> {
    let effective_role = if let Some(target_project_id) = project_id {
        verify_project_exists(pool, target_project_id).await?;
        if caller.is_platform_owner() {
            "OWNER".to_string()
        } else {
            let member_role: Option<String> = sqlx::query_scalar(
                "SELECT role FROM public.projects_projectmember WHERE project_id = $1 AND user_id = $2 LIMIT 1",
            )
            .bind(target_project_id)
            .bind(caller.id)
            .fetch_optional(pool)
            .await
            .map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("查询项目成员权限失败：{error}"),
                )
            })?;
            match member_role {
                Some(role) => role.trim().to_ascii_uppercase(),
                None => {
                    return Err((
                        StatusCode::FORBIDDEN,
                        "当前用户不是目标项目的成员，无权访问。".to_string(),
                    ));
                }
            }
        }
    } else {
        caller.platform_role.clone()
    };

    let policy = load_plugin_access_policy(pool).await?;
    let matrix_override = load_platform_matrix_override(pool, action).await?;
    evaluate_permission_decision(
        caller,
        &effective_role,
        action,
        &policy,
        matrix_override.as_deref(),
    )
}

pub async fn list_authorized_project_ids(
    pool: &PgPool,
    caller: &AuthenticatedCaller,
    action: &str,
) -> Result<Vec<i64>, (StatusCode, String)> {
    let policy = load_plugin_access_policy(pool).await?;
    if !evaluate_plugin_access(caller, &policy) {
        return Err((
            StatusCode::FORBIDDEN,
            "当前用户无权访问 MySQL 插件。".to_string(),
        ));
    }
    let matrix_override = load_platform_matrix_override(pool, action).await?;
    let rows = sqlx::query(
        "SELECT project_id::bigint AS project_id, role
         FROM public.projects_projectmember
         WHERE user_id = $1
         ORDER BY project_id ASC",
    )
    .bind(caller.id)
    .fetch_all(pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询用户所属项目失败：{error}"),
        )
    })?;

    let mut project_ids = Vec::new();
    for row in rows {
        let project_id: i64 = row.try_get("project_id").map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("解析项目成员记录失败：{error}"),
            )
        })?;
        let role: String = row.try_get("role").unwrap_or_default();
        if evaluate_permission_decision(
            caller,
            &role,
            action,
            &policy,
            matrix_override.as_deref(),
        )
        .is_ok()
        {
            project_ids.push(project_id);
        }
    }
    if project_ids.is_empty() {
        evaluate_permission_decision(
            caller,
            &caller.platform_role,
            action,
            &policy,
            matrix_override.as_deref(),
        )?;
    }
    Ok(project_ids)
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

pub fn match_database_patterns(database: &str, patterns: &[String]) -> bool {
    for pattern in patterns {
        let cleaned = pattern.trim();
        if cleaned.is_empty() {
            continue;
        }
        if cleaned == "*" || cleaned == database || matches_glob(cleaned, database) {
            return true;
        }
    }
    false
}

pub fn parse_allowed_database_patterns(raw_value: &Value) -> Vec<String> {
    raw_value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(|item| item.trim().to_string())
                .filter(|item| !item.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub fn check_binding_database_access(
    binding: &ProjectBindingAccess,
    database: &str,
    require_custom_sql: bool,
) -> Result<(), (StatusCode, String)> {
    if require_custom_sql && !binding.allow_custom_sql {
        return Err((
            StatusCode::FORBIDDEN,
            "当前项目绑定未开启自定义只读 SQL 查询权限。".to_string(),
        ));
    }
    let trimmed_database = database.trim();
    if require_custom_sql && binding.allowed_databases.is_empty() {
        return Err((
            StatusCode::FORBIDDEN,
            "当前项目未配置任何授权数据库。".to_string(),
        ));
    }
    if !trimmed_database.is_empty()
        && !match_database_patterns(trimmed_database, &binding.allowed_databases)
    {
        return Err((
            StatusCode::FORBIDDEN,
            format!("数据库 {trimmed_database} 不在当前项目授权白名单内。"),
        ));
    }
    Ok(())
}

pub fn authorize_database_access(
    caller: &AuthenticatedCaller,
    instance_enabled: bool,
    project_id: Option<i64>,
    bindings: &[ProjectBindingAccess],
    database: &str,
    require_custom_sql: bool,
) -> Result<(), (StatusCode, String)> {
    if !instance_enabled {
        return Err((StatusCode::FORBIDDEN, "目标 MySQL 实例已停用。".to_string()));
    }
    let trimmed_database = database.trim();
    if project_id.is_some() {
        let Some(binding) = bindings.first() else {
            if caller.is_platform_owner() {
                return Ok(());
            }
            return Err((
                StatusCode::FORBIDDEN,
                "当前项目未获得该 MySQL 实例的访问授权。".to_string(),
            ));
        };
        return check_binding_database_access(binding, trimmed_database, require_custom_sql);
    }
    if caller.is_platform_owner() {
        return Ok(());
    }
    if bindings.is_empty() {
        return Err((
            StatusCode::FORBIDDEN,
            "未指定项目且当前用户所属项目均未获得该 MySQL 实例的访问授权。".to_string(),
        ));
    }
    if bindings
        .iter()
        .any(|binding| check_binding_database_access(binding, trimmed_database, require_custom_sql).is_ok())
    {
        return Ok(());
    }
    if require_custom_sql && bindings.iter().all(|binding| !binding.allow_custom_sql) {
        return Err((
            StatusCode::FORBIDDEN,
            "当前用户所属项目均未开启自定义只读 SQL 查询权限。".to_string(),
        ));
    }
    if !trimmed_database.is_empty() {
        return Err((
            StatusCode::FORBIDDEN,
            format!("数据库 {trimmed_database} 不在当前用户所属项目的授权白名单内。"),
        ));
    }
    Err((
        StatusCode::FORBIDDEN,
        "当前用户所属项目未配置任何授权数据库。".to_string(),
    ))
}

pub fn filter_databases_with_bindings(
    databases: Vec<String>,
    bindings: &[ProjectBindingAccess],
) -> Vec<String> {
    if bindings.is_empty() {
        return Vec::new();
    }
    databases
        .into_iter()
        .filter(|database| {
            bindings
                .iter()
                .any(|binding| match_database_patterns(database, &binding.allowed_databases))
        })
        .collect()
}

pub async fn fetch_project_binding_access(
    pool: &PgPool,
    project_id: i64,
    instance_id: i64,
) -> Result<Option<ProjectBindingAccess>, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT id::bigint AS id,
                project_id::bigint AS project_id,
                instance_id::bigint AS instance_id,
                allowed_databases,
                default_database,
                allow_custom_sql
         FROM public.mysql_mysqlprojectbinding
         WHERE project_id = $1 AND instance_id = $2
         LIMIT 1",
    )
    .bind(project_id)
    .bind(instance_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询项目绑定失败：{error}"),
        )
    })?;

    Ok(row.map(|record| {
        let raw_allowed: Value = record
            .try_get("allowed_databases")
            .unwrap_or_else(|_| Value::Array(Vec::new()));
        ProjectBindingAccess {
            id: record.try_get("id").unwrap_or_default(),
            project_id: record.try_get("project_id").unwrap_or(project_id),
            instance_id: record.try_get("instance_id").unwrap_or(instance_id),
            allowed_databases: parse_allowed_database_patterns(&raw_allowed),
            default_database: record.try_get("default_database").unwrap_or_default(),
            allow_custom_sql: record.try_get("allow_custom_sql").unwrap_or(true),
        }
    }))
}

pub async fn load_authorized_bindings_for_instance(
    pool: &PgPool,
    caller: &AuthenticatedCaller,
    instance_id: i64,
    action: &str,
) -> Result<Vec<ProjectBindingAccess>, (StatusCode, String)> {
    let policy = load_plugin_access_policy(pool).await?;
    if !evaluate_plugin_access(caller, &policy) {
        return Err((
            StatusCode::FORBIDDEN,
            "当前用户无权访问 MySQL 插件。".to_string(),
        ));
    }
    let matrix_override = load_platform_matrix_override(pool, action).await?;
    let rows = sqlx::query(
        "SELECT b.id::bigint AS id,
                b.project_id::bigint AS project_id,
                b.instance_id::bigint AS instance_id,
                b.allowed_databases,
                b.default_database,
                b.allow_custom_sql,
                m.role AS member_role
         FROM public.mysql_mysqlprojectbinding b
         INNER JOIN public.projects_projectmember m
           ON m.project_id = b.project_id AND m.user_id = $1
         WHERE b.instance_id = $2
         ORDER BY b.project_id ASC",
    )
    .bind(caller.id)
    .bind(instance_id)
    .fetch_all(pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("查询用户项目数据库绑定失败：{error}"),
        )
    })?;

    let mut authorized = Vec::new();
    for record in rows {
        let member_role: String = record.try_get("member_role").unwrap_or_default();
        if evaluate_permission_decision(
            caller,
            &member_role,
            action,
            &policy,
            matrix_override.as_deref(),
        )
        .is_ok()
        {
            let raw_allowed: Value = record
                .try_get("allowed_databases")
                .unwrap_or_else(|_| Value::Array(Vec::new()));
            authorized.push(ProjectBindingAccess {
                id: record.try_get("id").unwrap_or_default(),
                project_id: record.try_get("project_id").unwrap_or_default(),
                instance_id: record.try_get("instance_id").unwrap_or(instance_id),
                allowed_databases: parse_allowed_database_patterns(&raw_allowed),
                default_database: record.try_get("default_database").unwrap_or_default(),
                allow_custom_sql: record.try_get("allow_custom_sql").unwrap_or(true),
            });
        }
    }
    Ok(authorized)
}

pub async fn assert_instance_database_access(
    pool: &PgPool,
    caller: &AuthenticatedCaller,
    instance: &MySqlInstanceRow,
    database: &str,
    project_id: Option<i64>,
    action: &str,
    require_custom_sql: bool,
) -> Result<(), (StatusCode, String)> {
    let bindings = match project_id {
        Some(target_project_id) => {
            require_mysql_permission(pool, caller, action, Some(target_project_id)).await?;
            match fetch_project_binding_access(pool, target_project_id, instance.id).await? {
                Some(binding) => vec![binding],
                None => Vec::new(),
            }
        }
        None => {
            if caller.is_platform_owner() {
                Vec::new()
            } else {
                load_authorized_bindings_for_instance(pool, caller, instance.id, action).await?
            }
        }
    };
    authorize_database_access(
        caller,
        instance.enabled,
        project_id,
        &bindings,
        database,
        require_custom_sql,
    )
}

pub async fn resolve_database_filter_bindings(
    pool: &PgPool,
    caller: &AuthenticatedCaller,
    instance: &MySqlInstanceRow,
    project_id: Option<i64>,
) -> Result<Option<Vec<ProjectBindingAccess>>, (StatusCode, String)> {
    if !instance.enabled {
        return Err((StatusCode::FORBIDDEN, "目标 MySQL 实例已停用。".to_string()));
    }
    match project_id {
        Some(target_project_id) => {
            require_mysql_permission(pool, caller, "mysql.view", Some(target_project_id)).await?;
            match fetch_project_binding_access(pool, target_project_id, instance.id).await? {
                Some(binding) => Ok(Some(vec![binding])),
                None if caller.is_platform_owner() => Ok(None),
                None => Ok(Some(Vec::new())),
            }
        }
        None => {
            if caller.is_platform_owner() {
                return Ok(None);
            }
            let bindings =
                load_authorized_bindings_for_instance(pool, caller, instance.id, "mysql.view")
                    .await?;
            if bindings.is_empty() {
                return Err((
                    StatusCode::FORBIDDEN,
                    "未指定项目且当前用户所属项目均未获得该 MySQL 实例的访问授权。".to_string(),
                ));
            }
            Ok(Some(bindings))
        }
    }
}

pub async fn resolve_effective_database(
    pool: &PgPool,
    caller: Option<&AuthenticatedCaller>,
    instance: &MySqlInstanceRow,
    project_id: Option<i64>,
    requested_database: Option<&str>,
    action: &str,
) -> Result<String, (StatusCode, String)> {
    let requested = requested_database.unwrap_or("").trim();
    if !requested.is_empty() {
        return Ok(requested.to_string());
    }
    if let Some(target_project_id) = project_id {
        if let Some(binding) =
            fetch_project_binding_access(pool, target_project_id, instance.id).await?
            && let Some(resolved) = pick_default_database_from_binding(&binding)
        {
            return Ok(resolved);
        }
    } else if let Some(active_caller) = caller
        && !active_caller.is_platform_owner()
    {
        let bindings =
            load_authorized_bindings_for_instance(pool, active_caller, instance.id, action)
                .await?;
        for binding in &bindings {
            if let Some(resolved) = pick_default_database_from_binding(binding) {
                return Ok(resolved);
            }
        }
    }
    Ok(instance.default_database.trim().to_string())
}

fn pick_default_database_from_binding(binding: &ProjectBindingAccess) -> Option<String> {
    if !binding.default_database.trim().is_empty() {
        return Some(binding.default_database.trim().to_string());
    }
    binding
        .allowed_databases
        .iter()
        .find(|pattern| !pattern.contains('*') && !pattern.contains('?'))
        .cloned()
}
