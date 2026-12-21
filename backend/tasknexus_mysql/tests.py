from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from unittest import mock

from django.test import TestCase

from projects.models import Project, ProjectMember
from users.models import User

from .client import execute_readonly_query, validate_identifier, validate_readonly_sql
from .exceptions import MySQLPluginError
from .mcp_tools import build_mysql_mcp_tools
from .models import MySQLAuditLog, MySQLInstance, MySQLProjectBinding
from .permissions import assert_database_allowed, filter_allowed_databases
from .plugin import MySQLPlugin
from .serializers import MySQLInstanceSerializer
from .services import mysql_instance_service, mysql_query_service


class MySQLPluginUnitTests(TestCase):
    def setUp(self):
        self.owner_user = User.objects.create_user(
            username="mysql_owner",
            password="test-password-123",
            platform_role="OWNER",
        )
        self.developer_user = User.objects.create_user(
            username="mysql_dev",
            password="test-password-123",
            platform_role="DEVELOPER",
        )
        self.project = Project.objects.create(name="数据库测试项目", created_by=self.owner_user)
        ProjectMember.objects.create(project=self.project, user=self.developer_user, role="DEVELOPER")

    def test_validate_readonly_sql_allows_readonly_and_blocks_writes(self):
        self.assertEqual(
            validate_readonly_sql("SELECT BattleId, UpdatedAt FROM gem_battle_query WHERE Status = 2;"),
            "SELECT BattleId, UpdatedAt FROM gem_battle_query WHERE Status = 2",
        )
        self.assertEqual(
            validate_readonly_sql("WITH latest AS (SELECT 1 AS id) SELECT * FROM latest"),
            "WITH latest AS (SELECT 1 AS id) SELECT * FROM latest",
        )
        self.assertEqual(
            validate_readonly_sql("SELECT 'DELETE FROM x; DROP TABLE y' AS note FROM t -- comment"),
            "SELECT 'DELETE FROM x; DROP TABLE y' AS note FROM t -- comment",
        )
        self.assertEqual(validate_readonly_sql("SHOW TABLES"), "SHOW TABLES")
        self.assertEqual(validate_readonly_sql("EXPLAIN SELECT 1"), "EXPLAIN SELECT 1")

        blocked_queries = [
            "",
            "   ",
            "DELETE FROM gem_battle_query",
            "UPDATE gem_battle_query SET Status = 3",
            "INSERT INTO t VALUES (1)",
            "DROP TABLE gem_battle_query",
            "SELECT 1; SELECT 2",
            "SELECT * FROM t FOR UPDATE",
            "SELECT * FROM t LOCK IN SHARE MODE",
            "SELECT * INTO OUTFILE '/tmp/a' FROM t",
            "/* unclosed comment SELECT 1",
        ]
        for query in blocked_queries:
            with self.assertRaises(MySQLPluginError, msg=query):
                validate_readonly_sql(query)

    def test_validate_identifier(self):
        self.assertEqual(validate_identifier("gem_game", "数据库"), "gem_game")
        with self.assertRaises(MySQLPluginError):
            validate_identifier("gem_game; DROP TABLE x", "数据库")

    def test_instance_serializer_encrypts_password(self):
        serializer = MySQLInstanceSerializer(
            data={
                "name": "测试游戏库",
                "slug": "test-game-db",
                "environment": "test",
                "host": "192.168.110.212",
                "port": 3306,
                "username": "readonly_user",
                "password": "super-secret-password",
                "default_database": "gem_game",
            }
        )
        self.assertTrue(serializer.is_valid(), serializer.errors)
        instance = serializer.save()
        self.assertTrue(instance.encrypted_password)
        self.assertNotIn("super-secret-password", instance.encrypted_password)

        output = MySQLInstanceSerializer(instance).data
        self.assertTrue(output["has_password"])
        self.assertNotIn("password", output)
        self.assertNotIn("encrypted_password", output)

    def test_project_database_isolation_and_services(self):
        instance_allowed = MySQLInstance.objects.create(
            name="内网测试库",
            slug="internal-db",
            environment="dev",
            host="127.0.0.1",
            port=3306,
            username="reader",
            default_database="gem_game",
        )
        MySQLInstance.objects.create(
            name="生产库",
            slug="prod-db",
            environment="prod",
            host="127.0.0.2",
            port=3306,
            username="reader",
            default_database="gem_game",
        )
        MySQLProjectBinding.objects.create(
            project=self.project,
            instance=instance_allowed,
            allowed_databases=["gem_*"],
            default_database="gem_game",
            allow_custom_sql=False,
        )

        visible = mysql_instance_service.list_instances(user=self.developer_user, project_id=self.project.id)
        self.assertEqual([item["slug"] for item in visible], ["internal-db"])

        allowed_databases = filter_allowed_databases(
            self.developer_user,
            instance_allowed,
            ["gem_game", "gem_config", "billing_secret"],
            self.project,
        )
        self.assertEqual(allowed_databases, ["gem_game", "gem_config"])

        with self.assertRaises(MySQLPluginError):
            assert_database_allowed(self.developer_user, instance_allowed, "billing_secret", self.project)

        with self.assertRaises(MySQLPluginError):
            assert_database_allowed(
                self.developer_user,
                instance_allowed,
                "gem_game",
                self.project,
                require_custom_sql=True,
            )

    def test_execute_readonly_query_serializes_and_truncates(self):
        instance = MySQLInstance.objects.create(
            name="查询测试库",
            slug="query-db",
            host="127.0.0.1",
            port=3306,
            username="reader",
            default_database="gem_game",
            max_rows=2,
        )
        fake_cursor = mock.MagicMock()
        fake_cursor.__enter__.return_value = fake_cursor
        fake_cursor.description = [("id",), ("amount",), ("created_at",), ("payload",)]
        fake_cursor.fetchmany.return_value = [
            (1, Decimal("12.50"), datetime(2026, 12, 21, 10, 0, 0), b"hello"),
            (2, Decimal("5.00"), datetime(2026, 12, 21, 10, 1, 0), b"world"),
            (3, Decimal("1.00"), datetime(2026, 12, 21, 10, 2, 0), b"extra"),
        ]
        fake_connection = mock.MagicMock()
        fake_connection.cursor.return_value = fake_cursor

        with mock.patch("tasknexus_mysql.client._open_connection", return_value=fake_connection):
            result = execute_readonly_query(
                instance,
                "gem_game",
                "SELECT id, amount, created_at, payload FROM demo WHERE id > %s",
                params=[0],
                max_rows=2,
            )
            self.assertEqual(result["row_count"], 2)
            self.assertTrue(result["truncated"])
            self.assertEqual(result["rows"][0]["amount"], 12.5)
            self.assertEqual(result["rows"][1]["amount"], 5)
            self.assertEqual(result["rows"][0]["payload"], "hello")

            service_result = mysql_query_service.execute_readonly(
                instance.id,
                "gem_game",
                "SELECT id FROM demo WHERE id = %s",
                params=[1],
                user=self.owner_user,
                record_audit=True,
            )
            self.assertEqual(service_result["row_count"], 2)
            self.assertEqual(MySQLAuditLog.objects.filter(action="query.readonly", succeeded=True).count(), 1)

    def test_plugin_contract_and_mcp_tools(self):
        plugin = MySQLPlugin()
        self.assertEqual(plugin.plugin_id, "mysql")
        self.assertIn("mysql.instances", plugin.get_services())
        self.assertIn("mysql.query", plugin.get_services())
        tool_names = {tool.name for tool in build_mysql_mcp_tools()}
        self.assertEqual(
            tool_names,
            {"mysql_list_instances", "mysql_list_tables", "mysql_describe_table", "mysql_query_readonly"},
        )
