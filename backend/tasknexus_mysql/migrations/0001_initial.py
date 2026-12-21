from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    initial = True

    dependencies = [
        ("projects", "0001_initial"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="MySQLInstance",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("name", models.CharField(max_length=128)),
                ("slug", models.SlugField(max_length=64, unique=True)),
                (
                    "environment",
                    models.CharField(
                        blank=True,
                        choices=[("dev", "DEV"), ("test", "TEST"), ("staging", "STAGING"), ("prod", "PROD")],
                        default="",
                        max_length=16,
                    ),
                ),
                ("host", models.CharField(max_length=255)),
                ("port", models.PositiveIntegerField(default=3306)),
                ("username", models.CharField(max_length=128)),
                ("encrypted_password", models.TextField(blank=True, default="")),
                ("default_database", models.CharField(blank=True, default="", max_length=128)),
                ("charset", models.CharField(default="utf8mb4", max_length=32)),
                (
                    "ssl_mode",
                    models.CharField(
                        choices=[("disabled", "禁用 SSL"), ("preferred", "优先 SSL"), ("required", "强制 SSL")],
                        default="disabled",
                        max_length=16,
                    ),
                ),
                ("connect_timeout", models.PositiveIntegerField(default=5)),
                ("read_timeout", models.PositiveIntegerField(default=15)),
                ("max_rows", models.PositiveIntegerField(default=500)),
                ("is_default", models.BooleanField(default=False)),
                ("enabled", models.BooleanField(default=True)),
                ("description", models.TextField(blank=True, default="")),
                ("last_version", models.CharField(blank=True, default="", max_length=128)),
                ("last_latency_ms", models.PositiveIntegerField(blank=True, null=True)),
                ("last_checked_at", models.DateTimeField(blank=True, null=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
            ],
            options={
                "ordering": ["-is_default", "name", "id"],
            },
        ),
        migrations.CreateModel(
            name="MySQLProjectBinding",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("allowed_databases", models.JSONField(blank=True, default=list)),
                ("default_database", models.CharField(blank=True, default="", max_length=128)),
                ("allow_custom_sql", models.BooleanField(default=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "instance",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="project_bindings",
                        to="mysql.mysqlinstance",
                    ),
                ),
                (
                    "project",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="mysql_database_bindings",
                        to="projects.project",
                    ),
                ),
            ],
            options={
                "ordering": ["project_id", "instance_id"],
                "unique_together": {("project", "instance")},
            },
        ),
        migrations.CreateModel(
            name="MySQLAuditLog",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("instance_slug", models.CharField(blank=True, default="", max_length=64)),
                (
                    "source",
                    models.CharField(
                        choices=[("console", "控制台"), ("service", "跨插件服务"), ("mcp", "MCP")],
                        default="console",
                        max_length=16,
                    ),
                ),
                ("database_name", models.CharField(blank=True, default="", max_length=128)),
                ("action", models.CharField(max_length=64)),
                ("sql_preview", models.TextField(blank=True, default="")),
                ("row_count", models.PositiveIntegerField(default=0)),
                ("elapsed_ms", models.PositiveIntegerField(default=0)),
                ("succeeded", models.BooleanField(default=True)),
                ("error_message", models.TextField(blank=True, default="")),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "instance",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="audit_logs",
                        to="mysql.mysqlinstance",
                    ),
                ),
                (
                    "operator",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="mysql_audit_logs",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
                (
                    "project",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="mysql_audit_logs",
                        to="projects.project",
                    ),
                ),
            ],
            options={
                "ordering": ["-created_at", "-id"],
            },
        ),
        migrations.AddIndex(
            model_name="mysqlauditlog",
            index=models.Index(fields=["instance", "created_at"], name="mysql_mysql_instanc_7f99e8_idx"),
        ),
        migrations.AddIndex(
            model_name="mysqlauditlog",
            index=models.Index(fields=["database_name", "created_at"], name="mysql_mysql_databas_985e54_idx"),
        ),
        migrations.AddIndex(
            model_name="mysqlauditlog",
            index=models.Index(fields=["action", "created_at"], name="mysql_mysql_action_998a1c_idx"),
        ),
    ]
