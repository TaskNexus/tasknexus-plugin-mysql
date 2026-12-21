from __future__ import annotations

from typing import Any

from .client import describe_table, execute_readonly_query, list_databases, list_tables
from .exceptions import MySQLPluginError
from .models import MySQLAuditLog, MySQLInstance, MySQLProjectBinding
from .permissions import (
    assert_database_allowed,
    filter_allowed_databases,
    is_platform_owner,
    record_audit_log,
    require_mysql_permission,
    resolve_project,
)


def _resolve_instance(instance_reference: int | str) -> MySQLInstance:
    if isinstance(instance_reference, int) or str(instance_reference).isdigit():
        instance = MySQLInstance.objects.filter(id=int(instance_reference), enabled=True).first()
    else:
        instance = MySQLInstance.objects.filter(slug=str(instance_reference).strip(), enabled=True).first()
    if instance is None:
        raise MySQLPluginError(f"未找到已启用的 MySQL 实例：{instance_reference}", 404)
    return instance


def _serialize_instance_summary(instance: MySQLInstance, default_database_override: str = "") -> dict[str, Any]:
    return {
        "id": instance.id,
        "name": instance.name,
        "slug": instance.slug,
        "environment": instance.environment,
        "host": instance.host,
        "port": instance.port,
        "default_database": default_database_override or instance.default_database,
        "last_version": instance.last_version,
        "is_default": instance.is_default,
    }


class MySQLInstanceService:
    def list_instances(self, user=None, project_id: int | str | None = None) -> list[dict[str, Any]]:
        project = resolve_project(project_id)
        if user is not None:
            require_mysql_permission(user, "mysql.view", project)
        queryset = MySQLInstance.objects.filter(enabled=True)
        bindings_by_instance: dict[int, MySQLProjectBinding] = {}
        if project is not None:
            bindings = MySQLProjectBinding.objects.filter(project=project)
            bindings_by_instance = {binding.instance_id: binding for binding in bindings}
            if user is not None and not is_platform_owner(user):
                queryset = queryset.filter(id__in=list(bindings_by_instance.keys()))
        results: list[dict[str, Any]] = []
        for instance in queryset:
            binding = bindings_by_instance.get(instance.id)
            default_database = binding.default_database if binding and binding.default_database else ""
            results.append(_serialize_instance_summary(instance, default_database))
        return results

    def get_instance(self, instance_reference: int | str) -> dict[str, Any]:
        instance = _resolve_instance(instance_reference)
        return _serialize_instance_summary(instance)

    def list_databases(
        self,
        instance_reference: int | str,
        user=None,
        project_id: int | str | None = None,
    ) -> list[str]:
        project = resolve_project(project_id)
        if user is not None:
            require_mysql_permission(user, "mysql.view", project)
        instance = _resolve_instance(instance_reference)
        databases = list_databases(instance)
        if user is None:
            return databases
        return filter_allowed_databases(user, instance, databases, project)

    def list_tables(
        self,
        instance_reference: int | str,
        database: str,
        user=None,
        project_id: int | str | None = None,
    ) -> list[dict[str, Any]]:
        project = resolve_project(project_id)
        instance = _resolve_instance(instance_reference)
        if user is not None:
            require_mysql_permission(user, "mysql.view", project)
            assert_database_allowed(user, instance, database, project)
        return list_tables(instance, database)

    def describe_table(
        self,
        instance_reference: int | str,
        database: str,
        table_name: str,
        user=None,
        project_id: int | str | None = None,
    ) -> list[dict[str, Any]]:
        project = resolve_project(project_id)
        instance = _resolve_instance(instance_reference)
        if user is not None:
            require_mysql_permission(user, "mysql.view", project)
            assert_database_allowed(user, instance, database, project)
        return describe_table(instance, database, table_name)

    def assert_access(
        self,
        user,
        instance_reference: int | str,
        database: str = "",
        *,
        action: str = "mysql.view",
        project_id: int | str | None = None,
    ) -> dict[str, Any]:
        project = resolve_project(project_id)
        require_mysql_permission(user, action, project)
        instance = _resolve_instance(instance_reference)
        effective_database = database.strip() or instance.default_database.strip()
        assert_database_allowed(user, instance, effective_database, project)
        return {
            "instance": _serialize_instance_summary(instance),
            "database": effective_database,
        }


class MySQLQueryService:
    def execute_readonly(
        self,
        instance_reference: int | str,
        database: str,
        sql: str,
        *,
        params: list[Any] | tuple[Any, ...] | dict[str, Any] | None = None,
        max_rows: int | None = None,
        user=None,
        project_id: int | str | None = None,
        source: str = MySQLAuditLog.Sources.SERVICE,
        record_audit: bool = False,
    ) -> dict[str, Any]:
        project = resolve_project(project_id)
        instance = _resolve_instance(instance_reference)
        effective_database = database.strip() or instance.default_database.strip()
        if user is not None:
            assert_database_allowed(user, instance, effective_database, project)
        try:
            result = execute_readonly_query(
                instance,
                effective_database,
                sql,
                params=params,
                max_rows=max_rows,
            )
        except MySQLPluginError as error:
            if record_audit:
                record_audit_log(
                    instance=instance,
                    operator=user,
                    action="query.readonly",
                    database_name=effective_database,
                    sql_preview=sql,
                    succeeded=False,
                    error_message=error.message,
                    project=project,
                    source=source,
                )
            raise
        if record_audit:
            record_audit_log(
                instance=instance,
                operator=user,
                action="query.readonly",
                database_name=effective_database,
                sql_preview=sql,
                row_count=result["row_count"],
                elapsed_ms=result["elapsed_ms"],
                succeeded=True,
                project=project,
                source=source,
            )
        return result


mysql_instance_service = MySQLInstanceService()
mysql_query_service = MySQLQueryService()
