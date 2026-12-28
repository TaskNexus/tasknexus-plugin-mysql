from datetime import timedelta

from django.test import TestCase

from time_utils.utils import now

from .cleanup import execute_audit_logs, preview_audit_logs
from .models import MySQLAuditLog


class MySQLCleanupTests(TestCase):
    def test_audit_logs_cleanup(self):
        old_time = now() - timedelta(days=100)
        old_log = MySQLAuditLog.objects.create(action="query", sql_preview="SELECT 1")
        MySQLAuditLog.objects.filter(id=old_log.id).update(created_at=old_time)
        recent_log = MySQLAuditLog.objects.create(action="query", sql_preview="SELECT 2")

        self.assertEqual(preview_audit_logs(90, 0, 100).deleted_count, 1)
        self.assertEqual(execute_audit_logs(90, 0, 50, 100).deleted_count, 1)
        self.assertFalse(MySQLAuditLog.objects.filter(id=old_log.id).exists())
        self.assertTrue(MySQLAuditLog.objects.filter(id=recent_log.id).exists())
