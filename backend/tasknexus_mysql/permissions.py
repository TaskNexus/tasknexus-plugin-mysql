from __future__ import annotations

import fnmatch

from config.permissions import check_platform_permission, check_project_permission
from projects.models import Project

from .exceptions import MySQLPluginError
from .models import MySQLAuditLog, MySQLInstance, MySQLProjectBinding


def resolve_project(project_id: int | str | None) -> Project | None:
    if project_id in (None, ""):
        return None
    try:
        parsed_id = int(project_id)
    except (TypeError, ValueError) as error:
        raise MySQLPluginError("项目 ID 格式不正确。", 400) from error
    project = Project.objects.filter(id=parsed_id).first()
    if project is None:
        raise MySQLPluginError("指定的项目不存在。", 404)
    return project


def require_mysql_permission(user, action: str, project: Project | None = None) -> None:
    if project is not None:
        check_project_permission(user, project, action)
        return
    check_platform_permission(user, action)


def is_platform_owner(user) -> bool:
    return getattr(user, "platform_role", None) == "OWNER"


def match_database_pattern(database: str, patterns: list[str]) -> bool:
    for pattern in patterns:
        cleaned = str(pattern).strip()
        if not cleaned:
            continue
        if cleaned == "*" or cleaned == database or fnmatch.fnmatchcase(database, cleaned):
            return True
    return False


def get_project_binding(project: Project, instance: MySQLInstance) -> MySQLProjectBinding | None:
    return MySQLProjectBinding.objects.filter(project=project, instance=instance).first()


def assert_database_allowed(
    user,
    instance: MySQLInstance,
    database: str,
    project: Project | None = None,
    *,
    require_custom_sql: bool = False,
) -> MySQLProjectBinding | None:
    if not instance.enabled:
        raise MySQLPluginError("目标 MySQL 实例已停用。", 403)
    if project is None:
        return None
    binding = get_project_binding(project, instance)
    if binding is None:
        if is_platform_owner(user):
            return None
        raise MySQLPluginError(f"当前项目未获得 MySQL 实例 {instance.name} 的访问授权。", 403)
    patterns = list(binding.allowed_databases or [])
    if database and not match_database_pattern(database, patterns):
        raise MySQLPluginError(f"数据库 {database} 不在当前项目授权白名单内。", 403)
    if require_custom_sql and not binding.allow_custom_sql:
        raise MySQLPluginError(f"当前项目在实例 {instance.name} 中未开启自定义只读 SQL 查询权限。", 403)
    return binding


def filter_allowed_databases(
    user,
    instance: MySQLInstance,
    databases: list[str],
    project: Project | None = None,
) -> list[str]:
    if project is None:
        return databases
    binding = get_project_binding(project, instance)
    if binding is None:
        return databases if is_platform_owner(user) else []
    patterns = list(binding.allowed_databases or [])
    return [database for database in databases if match_database_pattern(database, patterns)]


def record_audit_log(
    *,
    instance: MySQLInstance | None,
    operator,
    action: str,
    database_name: str = "",
    sql_preview: str = "",
    row_count: int = 0,
    elapsed_ms: int = 0,
    succeeded: bool = True,
    error_message: str = "",
    project: Project | None = None,
    source: str = MySQLAuditLog.Sources.CONSOLE,
) -> MySQLAuditLog:
    return MySQLAuditLog.objects.create(
        instance=instance,
        instance_slug=instance.slug if instance else "",
        project=project,
        operator=operator if getattr(operator, "is_authenticated", False) else None,
        source=source,
        database_name=database_name[:128],
        action=action[:64],
        sql_preview=sql_preview[:2000],
        row_count=max(0, int(row_count)),
        elapsed_ms=max(0, int(elapsed_ms)),
        succeeded=succeeded,
        error_message=error_message[:4096],
    )
