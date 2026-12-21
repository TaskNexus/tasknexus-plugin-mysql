from django.apps import AppConfig


class MySQLConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "tasknexus_mysql"
    label = "mysql"
    verbose_name = "MySQL"
