from __future__ import annotations

from rest_framework import serializers

from plugin_system.crypto import encrypt_secret

from .models import MySQLAuditLog, MySQLInstance, MySQLProjectBinding


class MySQLInstanceSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, required=False, allow_blank=True)
    has_password = serializers.SerializerMethodField()

    class Meta:
        model = MySQLInstance
        fields = [
            "id",
            "name",
            "slug",
            "environment",
            "host",
            "port",
            "username",
            "password",
            "has_password",
            "default_database",
            "charset",
            "ssl_mode",
            "connect_timeout",
            "read_timeout",
            "max_rows",
            "is_default",
            "enabled",
            "description",
            "last_version",
            "last_latency_ms",
            "last_checked_at",
            "created_at",
            "updated_at",
        ]
        read_only_fields = [
            "has_password",
            "last_version",
            "last_latency_ms",
            "last_checked_at",
            "created_at",
            "updated_at",
        ]

    def get_has_password(self, instance: MySQLInstance) -> bool:
        return bool(instance.encrypted_password)

    def validate_port(self, value: int) -> int:
        if not 1 <= int(value) <= 65535:
            raise serializers.ValidationError("端口号必须在 1 到 65535 之间。")
        return int(value)

    def validate_max_rows(self, value: int) -> int:
        if not 1 <= int(value) <= 5000:
            raise serializers.ValidationError("最大返回行数必须在 1 到 5000 之间。")
        return int(value)

    def _apply_password(self, validated_data: dict) -> None:
        raw_password = validated_data.pop("password", None)
        if raw_password is not None and raw_password != "":
            validated_data["encrypted_password"] = encrypt_secret(raw_password)

    def create(self, validated_data: dict) -> MySQLInstance:
        self._apply_password(validated_data)
        instance = super().create(validated_data)
        if instance.is_default:
            MySQLInstance.objects.exclude(id=instance.id).filter(is_default=True).update(is_default=False)
        return instance

    def update(self, instance: MySQLInstance, validated_data: dict) -> MySQLInstance:
        self._apply_password(validated_data)
        updated = super().update(instance, validated_data)
        if updated.is_default:
            MySQLInstance.objects.exclude(id=updated.id).filter(is_default=True).update(is_default=False)
        return updated


class MySQLProjectBindingSerializer(serializers.ModelSerializer):
    project_name = serializers.CharField(source="project.name", read_only=True)
    instance_name = serializers.CharField(source="instance.name", read_only=True)
    instance_slug = serializers.CharField(source="instance.slug", read_only=True)

    class Meta:
        model = MySQLProjectBinding
        fields = [
            "id",
            "project",
            "project_name",
            "instance",
            "instance_name",
            "instance_slug",
            "allowed_databases",
            "default_database",
            "allow_custom_sql",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["project_name", "instance_name", "instance_slug", "created_at", "updated_at"]

    def validate_allowed_databases(self, value):
        if not isinstance(value, list):
            raise serializers.ValidationError("allowed_databases 必须是字符串列表。")
        return [str(item).strip() for item in value if str(item).strip()]


class MySQLAuditLogSerializer(serializers.ModelSerializer):
    operator_name = serializers.SerializerMethodField()

    class Meta:
        model = MySQLAuditLog
        fields = [
            "id",
            "instance",
            "instance_slug",
            "project",
            "operator",
            "operator_name",
            "source",
            "database_name",
            "action",
            "sql_preview",
            "row_count",
            "elapsed_ms",
            "succeeded",
            "error_message",
            "created_at",
        ]

    def get_operator_name(self, audit_log: MySQLAuditLog) -> str:
        if audit_log.operator is None:
            return ""
        return audit_log.operator.username
