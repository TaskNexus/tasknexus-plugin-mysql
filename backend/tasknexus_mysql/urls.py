from django.urls import path

from . import views

urlpatterns = [
    path("instances/", views.MySQLInstanceListCreateView.as_view(), name="mysql-instances"),
    path("instances/<int:instance_id>/", views.MySQLInstanceDetailView.as_view(), name="mysql-instance-detail"),
    path("instances/<int:instance_id>/test/", views.MySQLInstanceTestView.as_view(), name="mysql-instance-test"),
    path("instances/<int:instance_id>/databases/", views.MySQLDatabasesView.as_view(), name="mysql-databases"),
    path("instances/<int:instance_id>/tables/", views.MySQLTablesView.as_view(), name="mysql-tables"),
    path(
        "instances/<int:instance_id>/tables/<str:table_name>/columns/",
        views.MySQLTableColumnsView.as_view(),
        name="mysql-table-columns",
    ),
    path("instances/<int:instance_id>/query/", views.MySQLQueryView.as_view(), name="mysql-query"),
    path("bindings/", views.MySQLBindingListCreateView.as_view(), name="mysql-bindings"),
    path("bindings/<int:binding_id>/", views.MySQLBindingDetailView.as_view(), name="mysql-binding-detail"),
    path("audit-logs/", views.MySQLAuditLogListView.as_view(), name="mysql-audit-logs"),
]
