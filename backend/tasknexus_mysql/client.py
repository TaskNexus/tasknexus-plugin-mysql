from __future__ import annotations

import base64
from datetime import date, datetime, time as dt_time, timedelta
from decimal import Decimal
import re
import ssl
import time
from typing import Any

from django.utils import timezone as django_timezone
from plugin_system.crypto import decrypt_secret
import pymysql
from pymysql.cursors import Cursor
from pymysql.err import MySQLError

from .exceptions import MySQLPluginError
from .models import MySQLInstance

ALLOWED_LEADING_KEYWORDS = {"SELECT", "SHOW", "DESCRIBE", "DESC", "EXPLAIN", "WITH"}
FORBIDDEN_KEYWORDS = {
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "ALTER",
    "CREATE",
    "TRUNCATE",
    "REPLACE",
    "GRANT",
    "REVOKE",
    "CALL",
    "SET",
    "LOCK",
    "UNLOCK",
    "HANDLER",
    "RENAME",
    "LOAD",
    "OUTFILE",
    "DUMPFILE",
    "SHUTDOWN",
    "FLUSH",
    "PURGE",
    "RESET",
    "KILL",
    "PREPARE",
    "EXECUTE",
    "DEALLOCATE",
}
IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9_$-]{1,128}$")
MAX_ROWS_HARD_LIMIT = 5000
SYSTEM_DATABASES = {"information_schema", "performance_schema", "mysql", "sys"}


def _strip_sql_for_inspection(sql: str) -> str:
    result: list[str] = []
    index = 0
    length = len(sql)
    in_single = False
    in_double = False
    in_backtick = False

    while index < length:
        char = sql[index]
        next_char = sql[index + 1] if index + 1 < length else ""

        if in_single:
            if char == "\\" and index + 1 < length:
                index += 2
                continue
            if char == "'":
                if next_char == "'":
                    index += 2
                    continue
                in_single = False
            index += 1
            continue

        if in_double:
            if char == "\\" and index + 1 < length:
                index += 2
                continue
            if char == '"':
                if next_char == '"':
                    index += 2
                    continue
                in_double = False
            index += 1
            continue

        if in_backtick:
            if char == "`":
                if next_char == "`":
                    index += 2
                    continue
                in_backtick = False
            index += 1
            continue

        if char == "'" :
            in_single = True
            result.append(" ")
            index += 1
            continue
        if char == '"':
            in_double = True
            result.append(" ")
            index += 1
            continue
        if char == "`":
            in_backtick = True
            result.append(" ")
            index += 1
            continue
        if char == "-" and next_char == "-":
            newline_index = sql.find("\n", index + 2)
            index = length if newline_index == -1 else newline_index + 1
            result.append(" ")
            continue
        if char == "#":
            newline_index = sql.find("\n", index + 1)
            index = length if newline_index == -1 else newline_index + 1
            result.append(" ")
            continue
        if char == "/" and next_char == "*":
            end_index = sql.find("*/", index + 2)
            if end_index == -1:
                raise MySQLPluginError("SQL 块注释未闭合。", 400)
            index = end_index + 2
            result.append(" ")
            continue

        result.append(char)
        index += 1

    if in_single or in_double or in_backtick:
        raise MySQLPluginError("SQL 字符串或标识符引号未闭合。", 400)

    return "".join(result)


def validate_readonly_sql(sql: str) -> str:
    cleaned = sql.strip()
    if not cleaned:
        raise MySQLPluginError("SQL 语句不能为空。", 400)

    stripped_raw = cleaned.rstrip(";").strip()
    if not stripped_raw:
        raise MySQLPluginError("SQL 语句不能为空。", 400)

    inspection = _strip_sql_for_inspection(stripped_raw).strip()
    if ";" in inspection:
        raise MySQLPluginError("禁止一次执行多条 SQL 语句。", 400)

    tokens = re.findall(r"[A-Za-z_]+", inspection.upper())
    if not tokens:
        raise MySQLPluginError("无法识别有效的 SQL 语句。", 400)

    leading = tokens[0]
    if leading not in ALLOWED_LEADING_KEYWORDS:
        raise MySQLPluginError(
            f"仅允许执行只读查询语句（SELECT/SHOW/DESCRIBE/EXPLAIN/WITH），已拦截：{leading}。",
            403,
        )

    for token in tokens:
        if token in FORBIDDEN_KEYWORDS:
            raise MySQLPluginError(f"检测到禁止的写操作或高危关键字：{token}。", 403)

    if re.search(r"\bFOR\s+(UPDATE|SHARE)\b", inspection, flags=re.IGNORECASE):
        raise MySQLPluginError("只读查询禁止使用 FOR UPDATE / FOR SHARE 锁子句。", 403)
    if re.search(r"\bLOCK\s+IN\s+SHARE\s+MODE\b", inspection, flags=re.IGNORECASE):
        raise MySQLPluginError("只读查询禁止使用 LOCK IN SHARE MODE 锁子句。", 403)

    if leading == "WITH" and "SELECT" not in tokens[1:]:
        raise MySQLPluginError("WITH 语句必须包含 SELECT 查询主体。", 403)

    return stripped_raw


def validate_identifier(identifier: str, label: str) -> str:
    cleaned = identifier.strip()
    if not IDENTIFIER_PATTERN.match(cleaned):
        raise MySQLPluginError(f"{label}名称不合法：{identifier}", 400)
    return cleaned


def _serialize_cell(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, datetime):
        return value.isoformat(sep=" ")
    if isinstance(value, (date, dt_time)):
        return value.isoformat()
    if isinstance(value, timedelta):
        return str(value)
    if isinstance(value, memoryview):
        value = value.tobytes()
    if isinstance(value, (bytes, bytearray)):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return f"base64:{base64.b64encode(bytes(value)).decode('ascii')}"
    return str(value)


def _open_connection(instance: MySQLInstance, database: str = ""):
    password = decrypt_secret(instance.encrypted_password) if instance.encrypted_password else ""
    target_database = database.strip() or instance.default_database.strip() or None
    kwargs: dict[str, Any] = {
        "host": instance.host.strip(),
        "port": int(instance.port or 3306),
        "user": instance.username.strip(),
        "password": password,
        "charset": instance.charset.strip() or "utf8mb4",
        "connect_timeout": max(1, min(int(instance.connect_timeout or 5), 30)),
        "read_timeout": max(1, min(int(instance.read_timeout or 15), 120)),
        "write_timeout": max(1, min(int(instance.read_timeout or 15), 120)),
        "autocommit": True,
        "cursorclass": Cursor,
    }
    if target_database:
        kwargs["database"] = target_database
    if instance.ssl_mode == MySQLInstance.SslModes.REQUIRED:
        ssl_context = ssl.create_default_context()
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE
        kwargs["ssl"] = ssl_context
    elif instance.ssl_mode == MySQLInstance.SslModes.PREFERRED:
        ssl_context = ssl.create_default_context()
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE
        kwargs["ssl"] = ssl_context

    try:
        connection = pymysql.connect(**kwargs)
    except MySQLError as error:
        raise MySQLPluginError(f"连接 MySQL 实例 {instance.name} 失败：{error}", 502) from error

    try:
        with connection.cursor() as cursor:
            cursor.execute("SET SESSION TRANSACTION READ ONLY")
            timeout_ms = max(1000, min(int(instance.read_timeout or 15) * 1000, 120000))
            try:
                cursor.execute(f"SET SESSION max_execution_time = {timeout_ms}")
            except MySQLError:
                pass
    except MySQLError:
        connection.close()
        raise
    return connection


def test_instance_connection(instance: MySQLInstance) -> dict[str, Any]:
    started = time.monotonic()
    connection = _open_connection(instance)
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT VERSION()")
            version_row = cursor.fetchone()
            version = str(version_row[0]) if version_row else ""
            cursor.execute("SHOW DATABASES")
            databases = [
                str(row[0])
                for row in cursor.fetchall()
                if row and str(row[0]) not in SYSTEM_DATABASES
            ]
        latency_ms = int((time.monotonic() - started) * 1000)
        instance.last_version = version[:128]
        instance.last_latency_ms = latency_ms
        instance.last_checked_at = django_timezone.now()
        instance.save(update_fields=["last_version", "last_latency_ms", "last_checked_at", "updated_at"])
        return {
            "connected": True,
            "version": version,
            "latency_ms": latency_ms,
            "database_count": len(databases),
            "databases": databases,
        }
    except MySQLError as error:
        raise MySQLPluginError(f"测试 MySQL 连接失败：{error}", 502) from error
    finally:
        connection.close()


def list_databases(instance: MySQLInstance, *, include_system: bool = False) -> list[str]:
    connection = _open_connection(instance)
    try:
        with connection.cursor() as cursor:
            cursor.execute("SHOW DATABASES")
            rows = [str(row[0]) for row in cursor.fetchall() if row]
        if include_system:
            return rows
        return [name for name in rows if name not in SYSTEM_DATABASES]
    except MySQLError as error:
        raise MySQLPluginError(f"获取数据库列表失败：{error}", 502) from error
    finally:
        connection.close()


def list_tables(instance: MySQLInstance, database: str) -> list[dict[str, Any]]:
    safe_database = validate_identifier(database, "数据库")
    connection = _open_connection(instance, safe_database)
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT TABLE_NAME, TABLE_TYPE, ENGINE, TABLE_ROWS, DATA_LENGTH, TABLE_COMMENT
                FROM information_schema.TABLES
                WHERE TABLE_SCHEMA = %s
                ORDER BY TABLE_NAME ASC
                """,
                (safe_database,),
            )
            results: list[dict[str, Any]] = []
            for row in cursor.fetchall():
                results.append(
                    {
                        "name": str(row[0] or ""),
                        "table_type": str(row[1] or ""),
                        "engine": str(row[2] or ""),
                        "estimated_rows": int(row[3] or 0),
                        "data_length": int(row[4] or 0),
                        "comment": str(row[5] or ""),
                    }
                )
            return results
    except MySQLError as error:
        raise MySQLPluginError(f"获取数据库 {safe_database} 表列表失败：{error}", 502) from error
    finally:
        connection.close()


def describe_table(instance: MySQLInstance, database: str, table_name: str) -> list[dict[str, Any]]:
    safe_database = validate_identifier(database, "数据库")
    safe_table = validate_identifier(table_name, "数据表")
    connection = _open_connection(instance, safe_database)
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_KEY, COLUMN_DEFAULT, EXTRA, COLUMN_COMMENT
                FROM information_schema.COLUMNS
                WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s
                ORDER BY ORDINAL_POSITION ASC
                """,
                (safe_database, safe_table),
            )
            columns: list[dict[str, Any]] = []
            for row in cursor.fetchall():
                columns.append(
                    {
                        "name": str(row[0] or ""),
                        "type": str(row[1] or ""),
                        "nullable": str(row[2] or "").upper() == "YES",
                        "key": str(row[3] or ""),
                        "default": _serialize_cell(row[4]),
                        "extra": str(row[5] or ""),
                        "comment": str(row[6] or ""),
                    }
                )
            return columns
    except MySQLError as error:
        raise MySQLPluginError(f"获取数据表 {safe_database}.{safe_table} 字段结构失败：{error}", 502) from error
    finally:
        connection.close()


def execute_readonly_query(
    instance: MySQLInstance,
    database: str,
    sql: str,
    *,
    params: list[Any] | tuple[Any, ...] | dict[str, Any] | None = None,
    max_rows: int | None = None,
) -> dict[str, Any]:
    validated_sql = validate_readonly_sql(sql)
    target_database = database.strip() or instance.default_database.strip()
    if target_database:
        target_database = validate_identifier(target_database, "数据库")
    effective_limit = max(
        1,
        min(
            int(max_rows if max_rows is not None else (instance.max_rows or 500)),
            MAX_ROWS_HARD_LIMIT,
        ),
    )

    started = time.monotonic()
    connection = _open_connection(instance, target_database)
    try:
        with connection.cursor() as cursor:
            if params is None:
                cursor.execute(validated_sql)
            else:
                cursor.execute(validated_sql, params)
            columns = [str(col[0]) for col in (cursor.description or [])]
            fetched = cursor.fetchmany(effective_limit + 1)
            truncated = len(fetched) > effective_limit
            rows_slice = fetched[:effective_limit]
            rows = [
                {
                    columns[index]: _serialize_cell(row[index])
                    for index in range(len(columns))
                }
                for row in rows_slice
            ]
        elapsed_ms = int((time.monotonic() - started) * 1000)
        return {
            "database": target_database,
            "columns": columns,
            "rows": rows,
            "row_count": len(rows),
            "truncated": truncated,
            "max_rows": effective_limit,
            "elapsed_ms": elapsed_ms,
        }
    except MySQLError as error:
        raise MySQLPluginError(f"执行只读 SQL 失败：{error}", 400) from error
    finally:
        connection.close()
