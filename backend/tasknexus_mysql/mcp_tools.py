from __future__ import annotations

from typing import Any

from plugin_system.base import PluginMcpTool

from .client import describe_table, execute_readonly_query, list_databases, list_tables
from .exceptions import MySQLPluginError
from .models import MySQLAuditLog, MySQLInstance
from .permissions import (
    assert_database_allowed,
    filter_allowed_databases,
    record_audit_log,
    require_mysql_permission,
    resolve_project,
)
from .services import mysql_instance_service


def _resolve_instance(instance_reference: str) -> MySQLInstance:
    cleaned = str(instance_reference or "").strip()
    if not cleaned:
        instance = (
            MySQLInstance.objects.filter(enabled=True, is_default=True).first()
            or MySQLInstance.objects.filter(enabled=True).first()
        )
    elif cleaned.isdigit():
        instance = MySQLInstance.objects.filter(id=int(cleaned), enabled=True).first()
    else:
        instance = MySQLInstance.objects.filter(slug=cleaned, enabled=True).first()
    if instance is None:
        raise MySQLPluginError(f"未找到可用的 MySQL 实例：{cleaned or '默认实例'}", 404)
    return instance


def build_mysql_mcp_tools() -> list[PluginMcpTool]:
    def tool_list_instances(user, arguments: dict[str, Any]):
        instances = mysql_instance_service.list_instances(
            user=user,
            project_id=arguments.get("project_id"),
        )
        return {"instances": instances}

    def tool_list_tables(user, arguments: dict[str, Any]):
        project = resolve_project(arguments.get("project_id"))
        require_mysql_permission(user, "mysql.view", project)
        instance = _resolve_instance(str(arguments.get("instance") or ""))
        database = str(arguments.get("database") or instance.default_database).strip()
        if not database:
            available = filter_allowed_databases(user, instance, list_databases(instance), project)
            return {"instance": instance.slug, "databases": available}
        assert_database_allowed(user, instance, database, project)
        return {
            "instance": instance.slug,
            "database": database,
            "tables": list_tables(instance, database),
        }

    def tool_describe_table(user, arguments: dict[str, Any]):
        project = resolve_project(arguments.get("project_id"))
        require_mysql_permission(user, "mysql.view", project)
        instance = _resolve_instance(str(arguments.get("instance") or ""))
        database = str(arguments.get("database") or instance.default_database).strip()
        table_name = str(arguments.get("table_name") or "").strip()
        if not database or not table_name:
            raise MySQLPluginError("请同时指定 database 与 table_name。", 400)
        assert_database_allowed(user, instance, database, project)
        return {
            "instance": instance.slug,
            "database": database,
            "table_name": table_name,
            "columns": describe_table(instance, database, table_name),
        }

    def tool_query_readonly(user, arguments: dict[str, Any]):
        project = resolve_project(arguments.get("project_id"))
        require_mysql_permission(user, "mysql.query", project)
        instance = _resolve_instance(str(arguments.get("instance") or ""))
        database = str(arguments.get("database") or instance.default_database).strip()
        sql = str(arguments.get("sql") or "")
        max_rows_raw = arguments.get("max_rows")
        max_rows = int(max_rows_raw) if max_rows_raw not in (None, "") else 100
        assert_database_allowed(user, instance, database, project, require_custom_sql=True)
        result = execute_readonly_query(instance, database, sql, max_rows=max_rows)
        record_audit_log(
            instance=instance,
            operator=user,
            action="mcp.query_readonly",
            database_name=database,
            sql_preview=sql,
            row_count=result["row_count"],
            elapsed_ms=result["elapsed_ms"],
            succeeded=True,
            project=project,
            source=MySQLAuditLog.Sources.MCP,
        )
        return result

    return [
        PluginMcpTool(
            name="mysql_list_instances",
            description="列出当前用户或项目有权限访问的已启用 MySQL 实例。",
            input_schema={
                "type": "object",
                "properties": {
                    "project_id": {"type": "integer", "description": "可选项目 ID"},
                },
            },
            handler=tool_list_instances,
        ),
        PluginMcpTool(
            name="mysql_list_tables",
            description="列出指定 MySQL 实例与数据库下的数据表；未传 database 时返回可访问数据库列表。",
            input_schema={
                "type": "object",
                "properties": {
                    "instance": {"type": "string", "description": "实例 slug 或 ID，留空使用默认实例"},
                    "database": {"type": "string", "description": "数据库名称"},
                    "project_id": {"type": "integer", "description": "可选项目 ID"},
                },
            },
            handler=tool_list_tables,
        ),
        PluginMcpTool(
            name="mysql_describe_table",
            description="查看指定 MySQL 数据表的字段结构、类型与索引键信息。",
            input_schema={
                "type": "object",
                "properties": {
                    "instance": {"type": "string", "description": "实例 slug 或 ID"},
                    "database": {"type": "string", "description": "数据库名称"},
                    "table_name": {"type": "string", "description": "数据表名称"},
                    "project_id": {"type": "integer", "description": "可选项目 ID"},
                },
                "required": ["table_name"],
            },
            handler=tool_describe_table,
        ),
        PluginMcpTool(
            name="mysql_query_readonly",
            description="对指定 MySQL 实例执行只读 SQL 查询（仅支持 SELECT/SHOW/DESCRIBE/EXPLAIN/WITH）。",
            input_schema={
                "type": "object",
                "properties": {
                    "instance": {"type": "string", "description": "实例 slug 或 ID"},
                    "database": {"type": "string", "description": "数据库名称"},
                    "sql": {"type": "string", "description": "只读 SQL 语句"},
                    "max_rows": {"type": "integer", "description": "最大返回行数，默认 100，最大 5000"},
                    "project_id": {"type": "integer", "description": "可选项目 ID"},
                },
                "required": ["sql"],
            },
            handler=tool_query_readonly,
        ),
    ]
