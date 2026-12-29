use std::time::{Duration, Instant};

use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use futures_util::TryStreamExt;
use serde_json::{Map, Number, Value, json};
use sqlx::mysql::{MySqlConnectOptions, MySqlConnection, MySqlRow, MySqlSslMode, types::MySqlTime};
use sqlx::{Column, ConnectOptions, Executor, Row, TypeInfo, ValueRef};

use crate::{MySqlInstanceRow, MySqlPluginState};

pub const ALLOWED_PREFIXES: &[&str] = &["SELECT", "SHOW", "DESCRIBE", "DESC", "EXPLAIN", "WITH"];

pub const FORBIDDEN_KEYWORDS: &[&str] = &[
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
    "DO",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "SAVEPOINT",
    "XA",
    "INSTALL",
    "UNINSTALL",
    "BINLOG",
    "IMPORT",
];

pub const SYSTEM_DATABASES: &[&str] = &["information_schema", "performance_schema", "mysql", "sys"];
pub const MAX_ROWS_HARD_LIMIT: usize = 5000;

pub fn strip_sql_for_inspection(sql: &str) -> Result<String, (StatusCode, String)> {
    let characters: Vec<char> = sql.chars().collect();
    let total = characters.len();
    let mut index = 0usize;
    let mut output = String::with_capacity(sql.len());
    let mut in_single_quote = false;
    let mut in_double_quote = false;
    let mut in_backtick = false;

    while index < total {
        let current = characters[index];
        let next = characters.get(index + 1).copied();

        if in_single_quote {
            if current == '\\' && index + 1 < total {
                index += 2;
                continue;
            }
            if current == '\'' {
                if next == Some('\'') {
                    index += 2;
                    continue;
                }
                in_single_quote = false;
            }
            index += 1;
            continue;
        }

        if in_double_quote {
            if current == '\\' && index + 1 < total {
                index += 2;
                continue;
            }
            if current == '"' {
                if next == Some('"') {
                    index += 2;
                    continue;
                }
                in_double_quote = false;
            }
            index += 1;
            continue;
        }

        if in_backtick {
            if current == '`' {
                if next == Some('`') {
                    index += 2;
                    continue;
                }
                in_backtick = false;
            }
            index += 1;
            continue;
        }

        if current == '\'' {
            in_single_quote = true;
            output.push(' ');
            index += 1;
            continue;
        }
        if current == '"' {
            in_double_quote = true;
            output.push(' ');
            index += 1;
            continue;
        }
        if current == '`' {
            in_backtick = true;
            output.push(' ');
            index += 1;
            continue;
        }
        if current == '-' && next == Some('-') {
            index += 2;
            while index < total && characters[index] != '\n' {
                index += 1;
            }
            output.push(' ');
            continue;
        }
        if current == '#' {
            index += 1;
            while index < total && characters[index] != '\n' {
                index += 1;
            }
            output.push(' ');
            continue;
        }
        if current == '/' && next == Some('*') {
            if characters.get(index + 2) == Some(&'!') {
                return Err((
                    StatusCode::FORBIDDEN,
                    "只读查询禁止使用 MySQL 条件执行注释。".to_string(),
                ));
            }
            index += 2;
            let mut closed = false;
            while index + 1 < total {
                if characters[index] == '*' && characters[index + 1] == '/' {
                    index += 2;
                    closed = true;
                    break;
                }
                index += 1;
            }
            if !closed {
                return Err((StatusCode::BAD_REQUEST, "SQL 块注释未闭合。".to_string()));
            }
            output.push(' ');
            continue;
        }

        output.push(current);
        index += 1;
    }

    if in_single_quote || in_double_quote || in_backtick {
        return Err((
            StatusCode::BAD_REQUEST,
            "SQL 字符串或标识符引号未闭合。".to_string(),
        ));
    }
    Ok(output)
}

fn strip_trailing_semicolon_outside_literals(sql: &str) -> String {
    let characters: Vec<char> = sql.chars().collect();
    let total = characters.len();
    let mut index = 0usize;
    let mut in_single_quote = false;
    let mut in_double_quote = false;
    let mut in_backtick = false;
    let mut last_code_index: Option<usize> = None;

    while index < total {
        let current = characters[index];
        let next = characters.get(index + 1).copied();

        if in_single_quote {
            if current == '\\' && index + 1 < total {
                index += 2;
                continue;
            }
            if current == '\'' {
                if next == Some('\'') {
                    index += 2;
                    continue;
                }
                in_single_quote = false;
            }
            last_code_index = Some(index);
            index += 1;
            continue;
        }
        if in_double_quote {
            if current == '\\' && index + 1 < total {
                index += 2;
                continue;
            }
            if current == '"' {
                if next == Some('"') {
                    index += 2;
                    continue;
                }
                in_double_quote = false;
            }
            last_code_index = Some(index);
            index += 1;
            continue;
        }
        if in_backtick {
            if current == '`' {
                if next == Some('`') {
                    index += 2;
                    continue;
                }
                in_backtick = false;
            }
            last_code_index = Some(index);
            index += 1;
            continue;
        }
        if current == '\'' {
            in_single_quote = true;
            last_code_index = Some(index);
            index += 1;
            continue;
        }
        if current == '"' {
            in_double_quote = true;
            last_code_index = Some(index);
            index += 1;
            continue;
        }
        if current == '`' {
            in_backtick = true;
            last_code_index = Some(index);
            index += 1;
            continue;
        }
        if current == '-' && next == Some('-') {
            index += 2;
            while index < total && characters[index] != '\n' {
                index += 1;
            }
            continue;
        }
        if current == '#' {
            index += 1;
            while index < total && characters[index] != '\n' {
                index += 1;
            }
            continue;
        }
        if current == '/' && next == Some('*') {
            index += 2;
            while index + 1 < total {
                if characters[index] == '*' && characters[index + 1] == '/' {
                    index += 2;
                    break;
                }
                index += 1;
            }
            continue;
        }
        if !current.is_whitespace() {
            last_code_index = Some(index);
        }
        index += 1;
    }

    if let Some(semicolon_index) = last_code_index
        && characters[semicolon_index] == ';'
    {
        let mut stripped: String = characters[..semicolon_index].iter().collect();
        let suffix: String = characters[semicolon_index + 1..].iter().collect();
        stripped.push_str(&suffix);
        return stripped.trim().to_string();
    }
    sql.trim().to_string()
}

pub fn validate_readonly_sql_with_status(raw_sql: &str) -> Result<String, (StatusCode, String)> {
    let trimmed = raw_sql.trim();
    if trimmed.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "SQL 语句不能为空。".to_string()));
    }
    let normalized = strip_trailing_semicolon_outside_literals(trimmed);
    if normalized.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "SQL 语句不能为空。".to_string()));
    }
    let inspection = strip_sql_for_inspection(&normalized)?;
    let trimmed_inspection = inspection.trim();
    if trimmed_inspection.contains(';') {
        return Err((
            StatusCode::BAD_REQUEST,
            "禁止一次执行多条 SQL 语句。".to_string(),
        ));
    }

    let tokens: Vec<String> = trimmed_inspection
        .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .filter(|token| !token.is_empty())
        .map(|token| token.to_ascii_uppercase())
        .collect();

    let first_token = tokens.first().ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "无法识别有效的 SQL 语句。".to_string(),
        )
    })?;
    if !ALLOWED_PREFIXES.contains(&first_token.as_str()) {
        return Err((
            StatusCode::FORBIDDEN,
            format!(
                "仅允许执行只读查询语句（SELECT/SHOW/DESCRIBE/DESC/EXPLAIN/WITH），已拦截：{first_token}。"
            ),
        ));
    }

    for (token_index, token) in tokens.iter().enumerate() {
        if token == "CREATE"
            && first_token == "SHOW"
            && token_index == 1
        {
            continue;
        }
        if token == "SET"
            && first_token == "SHOW"
            && token_index == 2
            && tokens.get(1).map(String::as_str) == Some("CHARACTER")
        {
            continue;
        }
        if FORBIDDEN_KEYWORDS.contains(&token.as_str()) {
            return Err((
                StatusCode::FORBIDDEN,
                format!("检测到禁止的写操作或高危关键字：{token}。"),
            ));
        }
    }

    for pair in tokens.windows(2) {
        if pair[0] == "FOR" && (pair[1] == "UPDATE" || pair[1] == "SHARE") {
            return Err((
                StatusCode::FORBIDDEN,
                "只读查询禁止使用 FOR UPDATE / FOR SHARE 锁子句。".to_string(),
            ));
        }
    }
    for window in tokens.windows(4) {
        if window[0] == "LOCK"
            && window[1] == "IN"
            && window[2] == "SHARE"
            && window[3] == "MODE"
        {
            return Err((
                StatusCode::FORBIDDEN,
                "只读查询禁止使用 LOCK IN SHARE MODE 锁子句。".to_string(),
            ));
        }
    }
    if first_token == "WITH" && !tokens.iter().skip(1).any(|token| token == "SELECT") {
        return Err((
            StatusCode::FORBIDDEN,
            "WITH 语句必须包含 SELECT 查询主体。".to_string(),
        ));
    }

    Ok(normalized)
}

pub fn validate_readonly_sql(raw_sql: &str) -> Result<String, String> {
    validate_readonly_sql_with_status(raw_sql).map_err(|(_, message)| message)
}

pub fn enforce_row_limit(requested_limit: usize, max_allowed_limit: usize) -> Result<usize, String> {
    if requested_limit == 0 || max_allowed_limit == 0 {
        return Err("查询行数上限必须大于零。".to_string());
    }
    Ok(requested_limit.min(max_allowed_limit).min(MAX_ROWS_HARD_LIMIT))
}

pub fn validate_identifier(identifier: &str, label: &str) -> Result<String, (StatusCode, String)> {
    let cleaned = identifier.trim();
    if cleaned.is_empty()
        || cleaned.len() > 128
        || !cleaned.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '$')
        })
    {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("{label}名称不合法：{identifier}"),
        ));
    }
    Ok(cleaned.to_string())
}

pub fn prepare_parameterized_sql(
    sql: &str,
    params: Option<&Value>,
) -> Result<(String, Vec<Value>), (StatusCode, String)> {
    let Some(raw_params) = params else {
        return Ok((sql.to_string(), Vec::new()));
    };
    if raw_params.is_null() {
        return Ok((sql.to_string(), Vec::new()));
    }

    match raw_params {
        Value::Array(items) => {
            if items.is_empty() {
                return Ok((sql.to_string(), Vec::new()));
            }
            let (rewritten, placeholder_count) = rewrite_positional_placeholders(sql)?;
            if placeholder_count != items.len() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!(
                        "SQL 参数占位符数量（{placeholder_count}）与传入参数数量（{}）不匹配。",
                        items.len()
                    ),
                ));
            }
            Ok((rewritten, items.clone()))
        }
        Value::Object(map) => {
            if map.is_empty() {
                return Ok((sql.to_string(), Vec::new()));
            }
            rewrite_named_placeholders(sql, map)
        }
        _ => Err((
            StatusCode::BAD_REQUEST,
            "SQL params 参数必须是数组或键值对象。".to_string(),
        )),
    }
}

fn rewrite_positional_placeholders(sql: &str) -> Result<(String, usize), (StatusCode, String)> {
    let characters: Vec<char> = sql.chars().collect();
    let total = characters.len();
    let mut index = 0usize;
    let mut output = String::with_capacity(sql.len());
    let mut placeholder_count = 0usize;
    let mut in_single_quote = false;
    let mut in_double_quote = false;
    let mut in_backtick = false;

    while index < total {
        let current = characters[index];
        let next = characters.get(index + 1).copied();

        if in_single_quote {
            output.push(current);
            if current == '\\' && index + 1 < total {
                output.push(characters[index + 1]);
                index += 2;
                continue;
            }
            if current == '\'' {
                if next == Some('\'') {
                    output.push('\'');
                    index += 2;
                    continue;
                }
                in_single_quote = false;
            }
            index += 1;
            continue;
        }
        if in_double_quote {
            output.push(current);
            if current == '\\' && index + 1 < total {
                output.push(characters[index + 1]);
                index += 2;
                continue;
            }
            if current == '"' {
                if next == Some('"') {
                    output.push('"');
                    index += 2;
                    continue;
                }
                in_double_quote = false;
            }
            index += 1;
            continue;
        }
        if in_backtick {
            output.push(current);
            if current == '`' {
                if next == Some('`') {
                    output.push('`');
                    index += 2;
                    continue;
                }
                in_backtick = false;
            }
            index += 1;
            continue;
        }

        if current == '\'' {
            in_single_quote = true;
            output.push(current);
            index += 1;
            continue;
        }
        if current == '"' {
            in_double_quote = true;
            output.push(current);
            index += 1;
            continue;
        }
        if current == '`' {
            in_backtick = true;
            output.push(current);
            index += 1;
            continue;
        }
        if current == '-' && next == Some('-') {
            while index < total && characters[index] != '\n' {
                output.push(characters[index]);
                index += 1;
            }
            continue;
        }
        if current == '#' {
            while index < total && characters[index] != '\n' {
                output.push(characters[index]);
                index += 1;
            }
            continue;
        }
        if current == '/' && next == Some('*') {
            output.push('/');
            output.push('*');
            index += 2;
            while index < total {
                if index + 1 < total && characters[index] == '*' && characters[index + 1] == '/' {
                    output.push('*');
                    output.push('/');
                    index += 2;
                    break;
                }
                output.push(characters[index]);
                index += 1;
            }
            continue;
        }
        if current == '?' {
            placeholder_count += 1;
            output.push('?');
            index += 1;
            continue;
        }
        if current == '%' && next == Some('s') {
            placeholder_count += 1;
            output.push('?');
            index += 2;
            continue;
        }
        if current == '%' && next == Some('%') {
            output.push('%');
            index += 2;
            continue;
        }

        output.push(current);
        index += 1;
    }

    Ok((output, placeholder_count))
}

fn rewrite_named_placeholders(
    sql: &str,
    parameter_map: &Map<String, Value>,
) -> Result<(String, Vec<Value>), (StatusCode, String)> {
    let characters: Vec<char> = sql.chars().collect();
    let total = characters.len();
    let mut index = 0usize;
    let mut output = String::with_capacity(sql.len());
    let mut values = Vec::new();
    let mut in_single_quote = false;
    let mut in_double_quote = false;
    let mut in_backtick = false;

    while index < total {
        let current = characters[index];
        let next = characters.get(index + 1).copied();

        if in_single_quote {
            output.push(current);
            if current == '\\' && index + 1 < total {
                output.push(characters[index + 1]);
                index += 2;
                continue;
            }
            if current == '\'' {
                if next == Some('\'') {
                    output.push('\'');
                    index += 2;
                    continue;
                }
                in_single_quote = false;
            }
            index += 1;
            continue;
        }
        if in_double_quote {
            output.push(current);
            if current == '\\' && index + 1 < total {
                output.push(characters[index + 1]);
                index += 2;
                continue;
            }
            if current == '"' {
                if next == Some('"') {
                    output.push('"');
                    index += 2;
                    continue;
                }
                in_double_quote = false;
            }
            index += 1;
            continue;
        }
        if in_backtick {
            output.push(current);
            if current == '`' {
                if next == Some('`') {
                    output.push('`');
                    index += 2;
                    continue;
                }
                in_backtick = false;
            }
            index += 1;
            continue;
        }

        if current == '\'' {
            in_single_quote = true;
            output.push(current);
            index += 1;
            continue;
        }
        if current == '"' {
            in_double_quote = true;
            output.push(current);
            index += 1;
            continue;
        }
        if current == '`' {
            in_backtick = true;
            output.push(current);
            index += 1;
            continue;
        }
        if current == '-' && next == Some('-') {
            while index < total && characters[index] != '\n' {
                output.push(characters[index]);
                index += 1;
            }
            continue;
        }
        if current == '#' {
            while index < total && characters[index] != '\n' {
                output.push(characters[index]);
                index += 1;
            }
            continue;
        }
        if current == '/' && next == Some('*') {
            output.push('/');
            output.push('*');
            index += 2;
            while index < total {
                if index + 1 < total && characters[index] == '*' && characters[index + 1] == '/' {
                    output.push('*');
                    output.push('/');
                    index += 2;
                    break;
                }
                output.push(characters[index]);
                index += 1;
            }
            continue;
        }
        if current == '%' && next == Some('(') {
            let mut close_index = index + 2;
            while close_index < total && characters[close_index] != ')' {
                close_index += 1;
            }
            if close_index + 1 < total && characters[close_index + 1] == 's' {
                let key: String = characters[index + 2..close_index].iter().collect();
                let value = parameter_map.get(&key).ok_or_else(|| {
                    (
                        StatusCode::BAD_REQUEST,
                        format!("SQL 命名参数缺失：{key}。"),
                    )
                })?;
                values.push(value.clone());
                output.push('?');
                index = close_index + 2;
                continue;
            }
        }
        if current == '%' && next == Some('%') {
            output.push('%');
            index += 2;
            continue;
        }
        if current == '?' {
            return Err((
                StatusCode::BAD_REQUEST,
                "命名参数模式不支持位置占位符 ?。".to_string(),
            ));
        }

        output.push(current);
        index += 1;
    }

    Ok((output, values))
}

pub fn decode_decimal_text(raw: &str) -> Value {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Value::String(String::new());
    }
    let (integer_part, fractional_part) = match trimmed.split_once('.') {
        Some((integer_segment, fractional_segment)) => (integer_segment, fractional_segment),
        None => (trimmed, ""),
    };
    let is_integral = fractional_part.is_empty()
        || fractional_part.bytes().all(|byte| byte == b'0');
    if is_integral {
        if let Ok(signed_value) = integer_part.parse::<i64>() {
            return Value::Number(Number::from(signed_value));
        }
        if let Ok(unsigned_value) = integer_part.parse::<u64>() {
            return Value::Number(Number::from(unsigned_value));
        }
        return Value::String(trimmed.to_string());
    }
    let significant_digits = trimmed
        .trim_start_matches(['+', '-'])
        .replace('.', "")
        .trim_start_matches('0')
        .trim_end_matches('0')
        .len();
    if significant_digits <= 15
        && let Ok(float_value) = trimmed.parse::<f64>()
        && let Some(number) = Number::from_f64(float_value)
    {
        return Value::Number(number);
    }
    Value::String(trimmed.to_string())
}

pub fn encode_binary_base64(bytes: &[u8]) -> Value {
    Value::String(format!("base64:{}", BASE64_STANDARD.encode(bytes)))
}

pub fn decode_bytes_utf8_or_base64(bytes: &[u8]) -> Value {
    match std::str::from_utf8(bytes) {
        Ok(text) => Value::String(text.to_string()),
        Err(_) => encode_binary_base64(bytes),
    }
}

pub fn decode_bit_bytes(bytes: &[u8]) -> Value {
    if bytes.is_empty() {
        return json!(0u64);
    }
    if bytes.len() <= 8 {
        let mut accumulator = 0u64;
        for &byte in bytes {
            accumulator = (accumulator << 8) | (byte as u64);
        }
        return json!(accumulator);
    }
    encode_binary_base64(bytes)
}

pub fn format_naive_datetime(datetime: NaiveDateTime) -> String {
    if datetime.and_utc().timestamp_subsec_micros() == 0 {
        datetime.format("%Y-%m-%d %H:%M:%S").to_string()
    } else {
        datetime.format("%Y-%m-%d %H:%M:%S%.6f").to_string()
    }
}

pub fn format_naive_date(date: NaiveDate) -> String {
    date.format("%Y-%m-%d").to_string()
}

pub fn format_mysql_time(time: &MySqlTime) -> String {
    let sign = if time.sign().is_negative() { "-" } else { "" };
    let hours = time.hours();
    let minutes = time.minutes();
    let seconds = time.seconds();
    let microseconds = time.microseconds();
    if microseconds == 0 {
        format!("{sign}{hours:02}:{minutes:02}:{seconds:02}")
    } else {
        format!("{sign}{hours:02}:{minutes:02}:{seconds:02}.{microseconds:06}")
    }
}

pub fn decode_mysql_cell(row: &MySqlRow, index: usize, type_name: &str) -> Value {
    let Ok(raw_value) = row.try_get_raw(index) else {
        return Value::Null;
    };
    if raw_value.is_null() {
        return Value::Null;
    }

    match type_name {
        "NULL" => Value::Null,
        "TINYINT" | "SMALLINT" | "MEDIUMINT" | "INT" | "BIGINT" | "BOOLEAN" => {
            if let Ok(signed_value) = row.try_get_unchecked::<i64, _>(index) {
                json!(signed_value)
            } else if let Ok(unsigned_value) = row.try_get_unchecked::<u64, _>(index) {
                json!(unsigned_value)
            } else if let Ok(text) = row.try_get_unchecked::<String, _>(index) {
                Value::String(text)
            } else {
                Value::Null
            }
        }
        "TINYINT UNSIGNED"
        | "SMALLINT UNSIGNED"
        | "MEDIUMINT UNSIGNED"
        | "INT UNSIGNED"
        | "BIGINT UNSIGNED"
        | "YEAR" => {
            if let Ok(unsigned_value) = row.try_get_unchecked::<u64, _>(index) {
                json!(unsigned_value)
            } else if let Ok(signed_value) = row.try_get_unchecked::<i64, _>(index) {
                json!(signed_value)
            } else if let Ok(text) = row.try_get_unchecked::<String, _>(index) {
                Value::String(text)
            } else {
                Value::Null
            }
        }
        "BIT" => {
            if let Ok(bit_value) = row.try_get_unchecked::<u64, _>(index) {
                json!(bit_value)
            } else if let Ok(bytes) = row.try_get_unchecked::<Vec<u8>, _>(index) {
                decode_bit_bytes(&bytes)
            } else {
                Value::Null
            }
        }
        "FLOAT" | "DOUBLE" => {
            if let Ok(float_value) = row.try_get_unchecked::<f64, _>(index) {
                Number::from_f64(float_value)
                    .map(Value::Number)
                    .unwrap_or(Value::Null)
            } else if let Ok(text) = row.try_get_unchecked::<String, _>(index) {
                decode_decimal_text(&text)
            } else {
                Value::Null
            }
        }
        "DECIMAL" | "NEWDECIMAL" => {
            if let Ok(text) = row.try_get_unchecked::<String, _>(index) {
                decode_decimal_text(&text)
            } else if let Ok(bytes) = row.try_get_unchecked::<Vec<u8>, _>(index) {
                decode_decimal_text(&String::from_utf8_lossy(&bytes))
            } else {
                Value::Null
            }
        }
        "DATETIME" | "TIMESTAMP" => {
            if let Ok(datetime) = row.try_get_unchecked::<NaiveDateTime, _>(index) {
                Value::String(format_naive_datetime(datetime))
            } else if let Ok(timestamp) = row.try_get_unchecked::<DateTime<Utc>, _>(index) {
                Value::String(format_naive_datetime(timestamp.naive_utc()))
            } else if let Ok(text) = row.try_get_unchecked::<String, _>(index) {
                Value::String(text)
            } else {
                Value::Null
            }
        }
        "DATE" => {
            if let Ok(date) = row.try_get_unchecked::<NaiveDate, _>(index) {
                Value::String(format_naive_date(date))
            } else if let Ok(text) = row.try_get_unchecked::<String, _>(index) {
                Value::String(text)
            } else {
                Value::Null
            }
        }
        "TIME" => {
            if let Ok(mysql_time) = row.try_get_unchecked::<MySqlTime, _>(index) {
                Value::String(format_mysql_time(&mysql_time))
            } else if let Ok(naive_time) = row.try_get_unchecked::<NaiveTime, _>(index) {
                Value::String(naive_time.format("%H:%M:%S").to_string())
            } else if let Ok(text) = row.try_get_unchecked::<String, _>(index) {
                Value::String(text)
            } else {
                Value::Null
            }
        }
        "JSON" => {
            if let Ok(json_value) = row.try_get_unchecked::<sqlx::types::Json<Value>, _>(index) {
                json_value.0
            } else if let Ok(text) = row.try_get_unchecked::<String, _>(index) {
                serde_json::from_str::<Value>(&text).unwrap_or(Value::String(text))
            } else if let Ok(bytes) = row.try_get_unchecked::<Vec<u8>, _>(index) {
                serde_json::from_slice::<Value>(&bytes)
                    .unwrap_or_else(|_| decode_bytes_utf8_or_base64(&bytes))
            } else {
                Value::Null
            }
        }
        "BINARY" | "VARBINARY" | "TINYBLOB" | "BLOB" | "MEDIUMBLOB" | "LONGBLOB" | "GEOMETRY" => {
            if let Ok(bytes) = row.try_get_unchecked::<Vec<u8>, _>(index) {
                encode_binary_base64(&bytes)
            } else {
                Value::Null
            }
        }
        _ => {
            if let Ok(text) = row.try_get_unchecked::<String, _>(index) {
                Value::String(text)
            } else if let Ok(bytes) = row.try_get_unchecked::<Vec<u8>, _>(index) {
                decode_bytes_utf8_or_base64(&bytes)
            } else {
                Value::Null
            }
        }
    }
}

pub fn decode_row_to_object(row: &MySqlRow) -> (Vec<String>, Value) {
    let column_count = row.columns().len();
    let mut columns = Vec::with_capacity(column_count);
    let mut object = Map::with_capacity(column_count);
    for (index, column) in row.columns().iter().enumerate() {
        let column_name = column.name().to_string();
        let type_name = column.type_info().name();
        let decoded = decode_mysql_cell(row, index, type_name);
        columns.push(column_name.clone());
        object.insert(column_name, decoded);
    }
    (columns, Value::Object(object))
}

fn decode_row_text(row: &MySqlRow, index: usize) -> String {
    let Ok(raw_value) = row.try_get_raw(index) else {
        return String::new();
    };
    if raw_value.is_null() {
        return String::new();
    }
    if let Ok(text) = row.try_get_unchecked::<String, _>(index) {
        return text;
    }
    if let Ok(bytes) = row.try_get_unchecked::<Vec<u8>, _>(index) {
        return String::from_utf8_lossy(&bytes).into_owned();
    }
    String::new()
}

fn decode_row_u64(row: &MySqlRow, index: usize) -> u64 {
    let Ok(raw_value) = row.try_get_raw(index) else {
        return 0;
    };
    if raw_value.is_null() {
        return 0;
    }
    if let Ok(unsigned_value) = row.try_get_unchecked::<u64, _>(index) {
        return unsigned_value;
    }
    if let Ok(signed_value) = row.try_get_unchecked::<i64, _>(index) {
        return signed_value.max(0) as u64;
    }
    if let Ok(text) = row.try_get_unchecked::<String, _>(index) {
        return text.trim().parse::<u64>().unwrap_or(0);
    }
    0
}

pub async fn connect_mysql_connection(
    state: &MySqlPluginState,
    instance: &MySqlInstanceRow,
    database_override: Option<&str>,
) -> Result<MySqlConnection, (StatusCode, String)> {
    let password = state.decrypt_secret(&instance.encrypted_password).await?;
    let ssl_mode = match instance.ssl_mode.trim().to_ascii_lowercase().as_str() {
        "required" => MySqlSslMode::Required,
        "preferred" => MySqlSslMode::Preferred,
        _ => MySqlSslMode::Disabled,
    };
    let charset = if instance.charset.trim().is_empty() {
        "utf8mb4"
    } else {
        instance.charset.trim()
    };
    let mut options = MySqlConnectOptions::new()
        .host(instance.host.trim())
        .port(instance.port.clamp(1, 65535) as u16)
        .username(instance.username.trim())
        .password(&password)
        .charset(charset)
        .ssl_mode(ssl_mode)
        .timezone(None)
        .statement_cache_capacity(0);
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

    let connect_timeout_seconds = instance.connect_timeout.clamp(1, 30) as u64;
    let mut connection = tokio::time::timeout(
        Duration::from_secs(connect_timeout_seconds),
        options.connect(),
    )
    .await
    .map_err(|_| {
        (
            StatusCode::GATEWAY_TIMEOUT,
            format!(
                "连接 MySQL 实例 {} 超时（超过 {connect_timeout_seconds} 秒）。",
                instance.name
            ),
        )
    })?
    .map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("连接 MySQL 实例 {} 失败：{error}", instance.name),
        )
    })?;

    connection
        .execute(sqlx::raw_sql("SET SESSION TRANSACTION READ ONLY"))
        .await
        .map_err(|error| {
            (
                StatusCode::BAD_GATEWAY,
                format!("设置 MySQL 只读会话失败：{error}"),
            )
        })?;

    let read_timeout_ms = (instance.read_timeout.clamp(1, 120) as u64) * 1000;
    let timeout_statement = format!("SET SESSION max_execution_time = {read_timeout_ms}");
    let _ = connection
        .execute(sqlx::raw_sql(&timeout_statement))
        .await;

    Ok(connection)
}

pub async fn test_instance_connection(
    state: &MySqlPluginState,
    instance: &MySqlInstanceRow,
) -> Result<Value, (StatusCode, String)> {
    let started = Instant::now();
    let mut connection = connect_mysql_connection(state, instance, None).await?;
    let read_timeout_seconds = instance.read_timeout.clamp(1, 120) as u64;

    let (version, databases) = tokio::time::timeout(
        Duration::from_secs(read_timeout_seconds),
        async {
            let version_row = connection
                .fetch_one(sqlx::raw_sql("SELECT VERSION()"))
                .await
                .map_err(|error| {
                    (
                        StatusCode::BAD_GATEWAY,
                        format!("测试 MySQL 连接失败：{error}"),
                    )
                })?;
            let version = decode_row_text(&version_row, 0);

            let database_rows = connection
                .fetch_all(sqlx::raw_sql("SHOW DATABASES"))
                .await
                .map_err(|error| {
                    (
                        StatusCode::BAD_GATEWAY,
                        format!("获取数据库列表失败：{error}"),
                    )
                })?;
            let databases: Vec<String> = database_rows
                .iter()
                .map(|row| decode_row_text(row, 0))
                .filter(|name| !name.is_empty() && !SYSTEM_DATABASES.contains(&name.as_str()))
                .collect();
            Ok::<(String, Vec<String>), (StatusCode, String)>((version, databases))
        },
    )
    .await
    .map_err(|_| {
        (
            StatusCode::GATEWAY_TIMEOUT,
            format!("测试 MySQL 连接超时（超过 {read_timeout_seconds} 秒）。"),
        )
    })??;

    let latency_ms = started.elapsed().as_millis() as i32;
    let truncated_version: String = version.chars().take(128).collect();
    sqlx::query(
        "UPDATE public.mysql_mysqlinstance
         SET last_version = $2, last_latency_ms = $3, last_checked_at = NOW(), updated_at = NOW()
         WHERE id = $1",
    )
    .bind(instance.id)
    .bind(&truncated_version)
    .bind(latency_ms)
    .execute(&state.pool)
    .await
    .map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("更新 MySQL 实例检测状态失败：{error}"),
        )
    })?;

    Ok(json!({
        "connected": true,
        "version": version,
        "latency_ms": latency_ms,
        "database_count": databases.len(),
        "databases": databases
    }))
}

pub async fn list_server_databases(
    state: &MySqlPluginState,
    instance: &MySqlInstanceRow,
    include_system: bool,
) -> Result<Vec<String>, (StatusCode, String)> {
    let mut connection = connect_mysql_connection(state, instance, None).await?;
    let read_timeout_seconds = instance.read_timeout.clamp(1, 120) as u64;
    let rows = tokio::time::timeout(
        Duration::from_secs(read_timeout_seconds),
        connection.fetch_all(sqlx::raw_sql("SHOW DATABASES")),
    )
    .await
    .map_err(|_| {
        (
            StatusCode::GATEWAY_TIMEOUT,
            format!("获取数据库列表超时（超过 {read_timeout_seconds} 秒）。"),
        )
    })?
    .map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("获取数据库列表失败：{error}"),
        )
    })?;

    Ok(rows
        .iter()
        .map(|row| decode_row_text(row, 0))
        .filter(|name| {
            !name.is_empty() && (include_system || !SYSTEM_DATABASES.contains(&name.as_str()))
        })
        .collect())
}

pub async fn list_database_tables(
    state: &MySqlPluginState,
    instance: &MySqlInstanceRow,
    database: &str,
) -> Result<Vec<Value>, (StatusCode, String)> {
    let safe_database = validate_identifier(database, "数据库")?;
    let mut connection = connect_mysql_connection(state, instance, Some(&safe_database)).await?;
    let read_timeout_seconds = instance.read_timeout.clamp(1, 120) as u64;

    let rows = tokio::time::timeout(
        Duration::from_secs(read_timeout_seconds),
        sqlx::query(
            "SELECT TABLE_NAME, TABLE_TYPE, COALESCE(ENGINE, ''), COALESCE(TABLE_ROWS, 0),
                    COALESCE(DATA_LENGTH, 0), COALESCE(TABLE_COMMENT, '')
             FROM information_schema.TABLES
             WHERE TABLE_SCHEMA = ?
             ORDER BY TABLE_NAME ASC",
        )
        .persistent(false)
        .bind(&safe_database)
        .fetch_all(&mut connection),
    )
    .await
    .map_err(|_| {
        (
            StatusCode::GATEWAY_TIMEOUT,
            format!("获取数据库 {safe_database} 表列表超时（超过 {read_timeout_seconds} 秒）。"),
        )
    })?
    .map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("获取数据库 {safe_database} 表列表失败：{error}"),
        )
    })?;

    Ok(rows
        .iter()
        .map(|row| {
            json!({
                "name": decode_row_text(row, 0),
                "table_type": decode_row_text(row, 1),
                "engine": decode_row_text(row, 2),
                "estimated_rows": decode_row_u64(row, 3),
                "data_length": decode_row_u64(row, 4),
                "comment": decode_row_text(row, 5)
            })
        })
        .collect())
}

pub async fn describe_database_table(
    state: &MySqlPluginState,
    instance: &MySqlInstanceRow,
    database: &str,
    table_name: &str,
) -> Result<Vec<Value>, (StatusCode, String)> {
    let safe_database = validate_identifier(database, "数据库")?;
    let safe_table = validate_identifier(table_name, "数据表")?;
    let mut connection = connect_mysql_connection(state, instance, Some(&safe_database)).await?;
    let read_timeout_seconds = instance.read_timeout.clamp(1, 120) as u64;

    let rows = tokio::time::timeout(
        Duration::from_secs(read_timeout_seconds),
        sqlx::query(
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COALESCE(COLUMN_KEY, ''),
                    COLUMN_DEFAULT, COALESCE(EXTRA, ''), COALESCE(COLUMN_COMMENT, '')
             FROM information_schema.COLUMNS
             WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?
             ORDER BY ORDINAL_POSITION ASC",
        )
        .persistent(false)
        .bind(&safe_database)
        .bind(&safe_table)
        .fetch_all(&mut connection),
    )
    .await
    .map_err(|_| {
        (
            StatusCode::GATEWAY_TIMEOUT,
            format!(
                "获取数据表 {safe_database}.{safe_table} 字段结构超时（超过 {read_timeout_seconds} 秒）。"
            ),
        )
    })?
    .map_err(|error| {
        (
            StatusCode::BAD_GATEWAY,
            format!("获取数据表 {safe_database}.{safe_table} 字段结构失败：{error}"),
        )
    })?;

    Ok(rows
        .iter()
        .map(|row| {
            let default_type = row
                .columns()
                .get(4)
                .map(|column| column.type_info().name())
                .unwrap_or("VARCHAR");
            let default_value = decode_mysql_cell(row, 4, default_type);
            json!({
                "name": decode_row_text(row, 0),
                "type": decode_row_text(row, 1),
                "nullable": decode_row_text(row, 2).eq_ignore_ascii_case("YES"),
                "key": decode_row_text(row, 3),
                "default": default_value,
                "extra": decode_row_text(row, 5),
                "comment": decode_row_text(row, 6)
            })
        })
        .collect())
}

fn bind_json_parameter<'query>(
    query: sqlx::query::Query<'query, sqlx::MySql, sqlx::mysql::MySqlArguments>,
    parameter: Value,
) -> sqlx::query::Query<'query, sqlx::MySql, sqlx::mysql::MySqlArguments> {
    match parameter {
        Value::Null => query.bind(Option::<String>::None),
        Value::Bool(boolean) => query.bind(boolean),
        Value::Number(number) => {
            if let Some(signed_value) = number.as_i64() {
                query.bind(signed_value)
            } else if let Some(unsigned_value) = number.as_u64() {
                query.bind(unsigned_value)
            } else if let Some(float_value) = number.as_f64() {
                query.bind(float_value)
            } else {
                query.bind(number.to_string())
            }
        }
        Value::String(text) => query.bind(text),
        Value::Array(_) | Value::Object(_) => query.bind(parameter.to_string()),
    }
}

pub async fn execute_readonly_query(
    state: &MySqlPluginState,
    instance: &MySqlInstanceRow,
    database: Option<&str>,
    sql: &str,
    params: Option<&Value>,
    max_rows: Option<usize>,
) -> Result<Value, (StatusCode, String)> {
    let safe_sql = validate_readonly_sql_with_status(sql)?;
    let target_database = database
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| instance.default_database.trim());
    let validated_database = if target_database.is_empty() {
        String::new()
    } else {
        validate_identifier(target_database, "数据库")?
    };

    let default_limit = instance.max_rows.max(1) as usize;
    let limit = enforce_row_limit(max_rows.unwrap_or(default_limit), MAX_ROWS_HARD_LIMIT)
        .map_err(|message| (StatusCode::BAD_REQUEST, message))?;

    let (prepared_sql, bound_values) = prepare_parameterized_sql(&safe_sql, params)?;

    let started = Instant::now();
    let mut connection = connect_mysql_connection(
        state,
        instance,
        (!validated_database.is_empty()).then_some(validated_database.as_str()),
    )
    .await?;
    let read_timeout_seconds = instance.read_timeout.clamp(1, 120) as u64;

    let (mut columns, result_rows, truncated) = tokio::time::timeout(
        Duration::from_secs(read_timeout_seconds),
        async {
            let mut columns = Vec::new();
            let mut result_rows = Vec::with_capacity(limit.min(1024));
            let mut truncated = false;

            if bound_values.is_empty() {
                let mut stream = connection.fetch(sqlx::raw_sql(&prepared_sql));
                while let Some(row) = stream
                    .try_next()
                    .await
                    .map_err(|error| (StatusCode::BAD_REQUEST, format!("执行只读 SQL 失败：{error}")))?
                {
                    if result_rows.len() >= limit {
                        truncated = true;
                        break;
                    }
                    let (row_columns, row_object) = decode_row_to_object(&row);
                    if columns.is_empty() {
                        columns = row_columns;
                    }
                    result_rows.push(row_object);
                }
            } else {
                let mut query = sqlx::query(&prepared_sql).persistent(false);
                for value in bound_values {
                    query = bind_json_parameter(query, value);
                }
                let mut stream = connection.fetch(query);
                while let Some(row) = stream
                    .try_next()
                    .await
                    .map_err(|error| (StatusCode::BAD_REQUEST, format!("执行只读 SQL 失败：{error}")))?
                {
                    if result_rows.len() >= limit {
                        truncated = true;
                        break;
                    }
                    let (row_columns, row_object) = decode_row_to_object(&row);
                    if columns.is_empty() {
                        columns = row_columns;
                    }
                    result_rows.push(row_object);
                }
            }

            if result_rows.is_empty()
                && columns.is_empty()
                && let Ok(described) = connection.describe(&prepared_sql).await
            {
                columns = described
                    .columns()
                    .iter()
                    .map(|column| column.name().to_string())
                    .collect();
            }

            Ok::<(Vec<String>, Vec<Value>, bool), (StatusCode, String)>((
                columns,
                result_rows,
                truncated,
            ))
        },
    )
    .await
    .map_err(|_| {
        (
            StatusCode::GATEWAY_TIMEOUT,
            format!("执行只读 SQL 超时（超过 {read_timeout_seconds} 秒）。"),
        )
    })??;

    if columns.is_empty()
        && !result_rows.is_empty()
        && let Some(first_row) = result_rows[0].as_object()
    {
        columns = first_row.keys().cloned().collect();
    }

    let elapsed_ms = started.elapsed().as_millis() as i64;
    Ok(json!({
        "database": validated_database,
        "columns": columns,
        "rows": result_rows,
        "row_count": result_rows.len(),
        "truncated": truncated,
        "max_rows": limit,
        "elapsed_ms": elapsed_ms
    }))
}
