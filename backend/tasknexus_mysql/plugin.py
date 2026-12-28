from plugin_system.base import (
    PluginCleanupProvider,
    PluginMcpTool,
    PluginPermissionGroup,
    PluginUrlMount,
    TaskNexusPlugin,
)

from .constants import MYSQL_PERMISSIONS, PLUGIN_ID


class MySQLPlugin(TaskNexusPlugin):
    plugin_id = PLUGIN_ID
    name = "MySQL"
    version = "0.1.0"
    description = "通用 MySQL 实例凭据托管、项目库授权隔离、安全只读 SQL 查询台、跨插件只读查询服务与 AI MCP 数据库只读诊断插件。"

    def get_django_apps(self) -> list[str]:
        return ["tasknexus_mysql.apps.MySQLConfig"]

    def get_url_mounts(self) -> list[PluginUrlMount]:
        return [
            PluginUrlMount(prefix="api/mysql/", urlconf="tasknexus_mysql.urls"),
        ]

    def get_permissions(self) -> dict[str, str]:
        return dict(MYSQL_PERMISSIONS)

    def get_permission_groups(self) -> list[PluginPermissionGroup]:
        return [
            PluginPermissionGroup(
                key="mysql",
                label_zh="MySQL 数据库只读运维",
                label_en="MySQL Read-only Operations",
                permissions=(
                    {
                        "key": "mysql.view",
                        "default_role": "REPORTER",
                        "label_zh": "查看已授权 MySQL 实例、数据库与表结构",
                        "label_en": "View authorized MySQL instances, databases, and table schemas",
                    },
                    {
                        "key": "mysql.query",
                        "default_role": "DEVELOPER",
                        "label_zh": "执行只读 SQL 查询（SELECT / SHOW / EXPLAIN）",
                        "label_en": "Execute read-only SQL queries",
                    },
                    {
                        "key": "mysql.manage",
                        "default_role": "OWNER",
                        "label_zh": "管理 MySQL 实例凭据、连接测试与项目库白名单授权",
                        "label_en": "Manage MySQL instances, credentials, and project database bindings",
                    },
                ),
            )
        ]

    def get_services(self) -> dict:
        from .services import mysql_instance_service, mysql_query_service

        return {
            "mysql.instances": mysql_instance_service,
            "mysql.query": mysql_query_service,
        }

    def get_mcp_tools(self) -> list[PluginMcpTool]:
        from .mcp_tools import build_mysql_mcp_tools

        return build_mysql_mcp_tools()

    def get_cleanup_providers(self) -> list[PluginCleanupProvider]:
        from .cleanup import build_mysql_cleanup_providers

        return build_mysql_cleanup_providers()
