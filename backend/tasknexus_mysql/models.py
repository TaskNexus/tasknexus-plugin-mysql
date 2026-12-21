from django.db import models

from projects.models import Project
from users.models import User


class MySQLInstance(models.Model):
    class Environments(models.TextChoices):
        DEV = "dev", "DEV"
        TEST = "test", "TEST"
        STAGING = "staging", "STAGING"
        PROD = "prod", "PROD"

    class SslModes(models.TextChoices):
        DISABLED = "disabled", "禁用 SSL"
        PREFERRED = "preferred", "优先 SSL"
        REQUIRED = "required", "强制 SSL"

    name = models.CharField(max_length=128)
    slug = models.SlugField(max_length=64, unique=True)
    environment = models.CharField(
        max_length=16,
        choices=Environments.choices,
        blank=True,
        default="",
    )
    host = models.CharField(max_length=255)
    port = models.PositiveIntegerField(default=3306)
    username = models.CharField(max_length=128)
    encrypted_password = models.TextField(blank=True, default="")
    default_database = models.CharField(max_length=128, blank=True, default="")
    charset = models.CharField(max_length=32, default="utf8mb4")
    ssl_mode = models.CharField(
        max_length=16,
        choices=SslModes.choices,
        default=SslModes.DISABLED,
    )
    connect_timeout = models.PositiveIntegerField(default=5)
    read_timeout = models.PositiveIntegerField(default=15)
    max_rows = models.PositiveIntegerField(default=500)
    is_default = models.BooleanField(default=False)
    enabled = models.BooleanField(default=True)
    description = models.TextField(blank=True, default="")
    last_version = models.CharField(max_length=128, blank=True, default="")
    last_latency_ms = models.PositiveIntegerField(null=True, blank=True)
    last_checked_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-is_default", "name", "id"]

    def __str__(self) -> str:
        return f"MySQLInstance<{self.slug}:{self.host}:{self.port}>"


class MySQLProjectBinding(models.Model):
    project = models.ForeignKey(
        Project,
        on_delete=models.CASCADE,
        related_name="mysql_database_bindings",
    )
    instance = models.ForeignKey(
        MySQLInstance,
        on_delete=models.CASCADE,
        related_name="project_bindings",
    )
    allowed_databases = models.JSONField(default=list, blank=True)
    default_database = models.CharField(max_length=128, blank=True, default="")
    allow_custom_sql = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        unique_together = ("project", "instance")
        ordering = ["project_id", "instance_id"]


class MySQLAuditLog(models.Model):
    class Sources(models.TextChoices):
        CONSOLE = "console", "控制台"
        SERVICE = "service", "跨插件服务"
        MCP = "mcp", "MCP"

    instance = models.ForeignKey(
        MySQLInstance,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="audit_logs",
    )
    instance_slug = models.CharField(max_length=64, blank=True, default="")
    project = models.ForeignKey(
        Project,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="mysql_audit_logs",
    )
    operator = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="mysql_audit_logs",
    )
    source = models.CharField(max_length=16, choices=Sources.choices, default=Sources.CONSOLE)
    database_name = models.CharField(max_length=128, blank=True, default="")
    action = models.CharField(max_length=64)
    sql_preview = models.TextField(blank=True, default="")
    row_count = models.PositiveIntegerField(default=0)
    elapsed_ms = models.PositiveIntegerField(default=0)
    succeeded = models.BooleanField(default=True)
    error_message = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        indexes = [
            models.Index(fields=["instance", "created_at"]),
            models.Index(fields=["database_name", "created_at"]),
            models.Index(fields=["action", "created_at"]),
        ]
