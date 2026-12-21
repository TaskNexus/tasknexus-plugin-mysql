from __future__ import annotations

from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.settings import api_settings
from rest_framework.views import APIView

from config.pagination import StandardResultsSetPagination

from .authentication import OptionalPersonalAccessTokenAuthentication
from .client import (
    describe_table,
    execute_readonly_query,
    list_databases,
    list_tables,
    test_instance_connection,
)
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
from .serializers import (
    MySQLAuditLogSerializer,
    MySQLInstanceSerializer,
    MySQLProjectBindingSerializer,
)


def _error_response(error: MySQLPluginError) -> Response:
    return Response({"detail": error.message}, status=error.status_code)


class MySQLAPIView(APIView):
    authentication_classes = [
        OptionalPersonalAccessTokenAuthentication,
        *api_settings.DEFAULT_AUTHENTICATION_CLASSES,
    ]
    permission_classes = [IsAuthenticated]


def _get_instance(instance_id: int) -> MySQLInstance:
    instance = MySQLInstance.objects.filter(id=instance_id).first()
    if instance is None:
        raise MySQLPluginError("指定的 MySQL 实例不存在。", 404)
    return instance


def _resolve_request_project(request):
    project_id = request.query_params.get("project_id")
    if project_id in (None, "") and isinstance(request.data, dict):
        project_id = request.data.get("project_id")
    return resolve_project(project_id)


def _resolve_database(request, instance: MySQLInstance, project) -> str:
    database = str(request.query_params.get("database") or "").strip()
    if not database and isinstance(request.data, dict):
        database = str(request.data.get("database") or "").strip()
    if not database:
        if project is not None:
            binding = MySQLProjectBinding.objects.filter(project=project, instance=instance).first()
            if binding and binding.default_database:
                database = binding.default_database
            elif binding and binding.allowed_databases:
                first_pattern = str(binding.allowed_databases[0]).strip()
                if "*" not in first_pattern:
                    database = first_pattern
        if not database:
            database = instance.default_database or ""
    return database


class MySQLInstanceListCreateView(MySQLAPIView):
    def get(self, request):
        try:
            project = _resolve_request_project(request)
            require_mysql_permission(request.user, "mysql.view", project)
            queryset = MySQLInstance.objects.all()
            if project is not None and not is_platform_owner(request.user):
                instance_ids = list(
                    MySQLProjectBinding.objects.filter(project=project).values_list("instance_id", flat=True)
                )
                queryset = queryset.filter(id__in=instance_ids, enabled=True)
            elif str(request.query_params.get("enabled_only") or "").lower() in ("1", "true", "yes"):
                queryset = queryset.filter(enabled=True)
            serializer = MySQLInstanceSerializer(queryset, many=True)
            return Response({"results": serializer.data})
        except MySQLPluginError as error:
            return _error_response(error)

    def post(self, request):
        try:
            require_mysql_permission(request.user, "mysql.manage")
            serializer = MySQLInstanceSerializer(data=request.data)
            serializer.is_valid(raise_exception=True)
            instance = serializer.save()
            record_audit_log(
                instance=instance,
                operator=request.user,
                action="instance.create",
                database_name=instance.default_database,
            )
            return Response(MySQLInstanceSerializer(instance).data, status=status.HTTP_201_CREATED)
        except MySQLPluginError as error:
            return _error_response(error)


class MySQLInstanceDetailView(MySQLAPIView):
    def get(self, request, instance_id: int):
        try:
            project = _resolve_request_project(request)
            require_mysql_permission(request.user, "mysql.view", project)
            instance = _get_instance(instance_id)
            assert_database_allowed(request.user, instance, "", project)
            return Response(MySQLInstanceSerializer(instance).data)
        except MySQLPluginError as error:
            return _error_response(error)

    def patch(self, request, instance_id: int):
        try:
            require_mysql_permission(request.user, "mysql.manage")
            instance = _get_instance(instance_id)
            serializer = MySQLInstanceSerializer(instance, data=request.data, partial=True)
            serializer.is_valid(raise_exception=True)
            updated = serializer.save()
            record_audit_log(
                instance=updated,
                operator=request.user,
                action="instance.update",
                database_name=updated.default_database,
            )
            return Response(MySQLInstanceSerializer(updated).data)
        except MySQLPluginError as error:
            return _error_response(error)

    def delete(self, request, instance_id: int):
        try:
            require_mysql_permission(request.user, "mysql.manage")
            instance = _get_instance(instance_id)
            record_audit_log(
                instance=instance,
                operator=request.user,
                action="instance.delete",
                database_name=instance.default_database,
            )
            instance.delete()
            return Response(status=status.HTTP_204_NO_CONTENT)
        except MySQLPluginError as error:
            return _error_response(error)


class MySQLInstanceTestView(MySQLAPIView):
    def post(self, request, instance_id: int):
        try:
            require_mysql_permission(request.user, "mysql.manage")
            instance = _get_instance(instance_id)
            result = test_instance_connection(instance)
            record_audit_log(
                instance=instance,
                operator=request.user,
                action="instance.test",
                database_name=instance.default_database,
                elapsed_ms=result["latency_ms"],
                succeeded=True,
            )
            return Response(result)
        except MySQLPluginError as error:
            return _error_response(error)


class MySQLDatabasesView(MySQLAPIView):
    def get(self, request, instance_id: int):
        try:
            project = _resolve_request_project(request)
            require_mysql_permission(request.user, "mysql.view", project)
            instance = _get_instance(instance_id)
            if not instance.enabled:
                raise MySQLPluginError("目标 MySQL 实例已停用。", 403)
            databases = list_databases(instance)
            allowed = filter_allowed_databases(request.user, instance, databases, project)
            return Response({"instance": instance.slug, "databases": allowed})
        except MySQLPluginError as error:
            return _error_response(error)


class MySQLTablesView(MySQLAPIView):
    def get(self, request, instance_id: int):
        try:
            project = _resolve_request_project(request)
            require_mysql_permission(request.user, "mysql.view", project)
            instance = _get_instance(instance_id)
            database = _resolve_database(request, instance, project)
            if not database:
                raise MySQLPluginError("请先指定要查看的数据库名称。", 400)
            assert_database_allowed(request.user, instance, database, project)
            tables = list_tables(instance, database)
            return Response({"instance": instance.slug, "database": database, "tables": tables})
        except MySQLPluginError as error:
            return _error_response(error)


class MySQLTableColumnsView(MySQLAPIView):
    def get(self, request, instance_id: int, table_name: str):
        try:
            project = _resolve_request_project(request)
            require_mysql_permission(request.user, "mysql.view", project)
            instance = _get_instance(instance_id)
            database = _resolve_database(request, instance, project)
            if not database:
                raise MySQLPluginError("请先指定数据库名称。", 400)
            assert_database_allowed(request.user, instance, database, project)
            columns = describe_table(instance, database, table_name)
            return Response(
                {
                    "instance": instance.slug,
                    "database": database,
                    "table": table_name,
                    "columns": columns,
                }
            )
        except MySQLPluginError as error:
            return _error_response(error)


class MySQLQueryView(MySQLAPIView):
    def post(self, request, instance_id: int):
        project = None
        instance = None
        database = ""
        sql = ""
        try:
            project = _resolve_request_project(request)
            require_mysql_permission(request.user, "mysql.query", project)
            instance = _get_instance(instance_id)
            database = _resolve_database(request, instance, project)
            sql = str(request.data.get("sql") or "")
            max_rows_raw = request.data.get("max_rows")
            max_rows = int(max_rows_raw) if max_rows_raw not in (None, "") else None
            assert_database_allowed(request.user, instance, database, project, require_custom_sql=True)
            result = execute_readonly_query(instance, database, sql, max_rows=max_rows)
            record_audit_log(
                instance=instance,
                operator=request.user,
                action="query.readonly",
                database_name=database,
                sql_preview=sql,
                row_count=result["row_count"],
                elapsed_ms=result["elapsed_ms"],
                succeeded=True,
                project=project,
                source=MySQLAuditLog.Sources.CONSOLE,
            )
            return Response(result)
        except MySQLPluginError as error:
            if instance is not None:
                record_audit_log(
                    instance=instance,
                    operator=request.user,
                    action="query.readonly",
                    database_name=database,
                    sql_preview=sql,
                    succeeded=False,
                    error_message=error.message,
                    project=project,
                    source=MySQLAuditLog.Sources.CONSOLE,
                )
            return _error_response(error)
        except ValueError:
            return Response({"detail": "max_rows 必须是整数。"}, status=400)


class MySQLBindingListCreateView(MySQLAPIView):
    def get(self, request):
        try:
            project = _resolve_request_project(request)
            if project is not None:
                require_mysql_permission(request.user, "mysql.view", project)
                queryset = MySQLProjectBinding.objects.filter(project=project).select_related("project", "instance")
            else:
                require_mysql_permission(request.user, "mysql.manage")
                queryset = MySQLProjectBinding.objects.all().select_related("project", "instance")
            return Response({"results": MySQLProjectBindingSerializer(queryset, many=True).data})
        except MySQLPluginError as error:
            return _error_response(error)

    def post(self, request):
        try:
            require_mysql_permission(request.user, "mysql.manage")
            serializer = MySQLProjectBindingSerializer(data=request.data)
            serializer.is_valid(raise_exception=True)
            binding = serializer.save()
            return Response(MySQLProjectBindingSerializer(binding).data, status=status.HTTP_201_CREATED)
        except MySQLPluginError as error:
            return _error_response(error)


class MySQLBindingDetailView(MySQLAPIView):
    def patch(self, request, binding_id: int):
        try:
            require_mysql_permission(request.user, "mysql.manage")
            binding = MySQLProjectBinding.objects.filter(id=binding_id).first()
            if binding is None:
                raise MySQLPluginError("指定的项目数据库授权绑定不存在。", 404)
            serializer = MySQLProjectBindingSerializer(binding, data=request.data, partial=True)
            serializer.is_valid(raise_exception=True)
            updated = serializer.save()
            return Response(MySQLProjectBindingSerializer(updated).data)
        except MySQLPluginError as error:
            return _error_response(error)

    def delete(self, request, binding_id: int):
        try:
            require_mysql_permission(request.user, "mysql.manage")
            binding = MySQLProjectBinding.objects.filter(id=binding_id).first()
            if binding is None:
                raise MySQLPluginError("指定的项目数据库授权绑定不存在。", 404)
            binding.delete()
            return Response(status=status.HTTP_204_NO_CONTENT)
        except MySQLPluginError as error:
            return _error_response(error)


class MySQLAuditLogListView(MySQLAPIView):
    def get(self, request):
        try:
            project = _resolve_request_project(request)
            require_mysql_permission(request.user, "mysql.manage", project)
            queryset = MySQLAuditLog.objects.select_related("operator", "instance", "project")
            if project is not None:
                queryset = queryset.filter(project=project)
            instance_id = request.query_params.get("instance_id")
            if instance_id and str(instance_id).isdigit():
                queryset = queryset.filter(instance_id=int(instance_id))
            paginator = StandardResultsSetPagination()
            page = paginator.paginate_queryset(queryset, request)
            serializer = MySQLAuditLogSerializer(page, many=True)
            return paginator.get_paginated_response(serializer.data)
        except MySQLPluginError as error:
            return _error_response(error)
