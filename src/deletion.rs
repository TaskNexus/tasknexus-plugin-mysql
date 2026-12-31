use std::sync::Arc;

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use sqlx::PgPool;

use crate::auth::{AuthenticatedHttpUser, require_mysql_permission};
use crate::{MySqlPluginState, error_response, fetch_instance_by_id};

const FK_POLICY_SQL: &str = r#"
DO $$
DECLARE
    fk_record RECORD;
BEGIN
    FOR fk_record IN
        SELECT
            ns.nspname AS schema_name,
            cls.relname AS table_name,
            c.conname AS constraint_name,
            att.attname AS column_name,
            ref_cls.relname AS referenced_table_name,
            ref_att.attname AS referenced_column_name,
            c.condeferrable,
            c.condeferred
        FROM pg_constraint c
        JOIN pg_class cls ON cls.oid = c.conrelid
        JOIN pg_namespace ns ON ns.oid = cls.relnamespace
        JOIN pg_class ref_cls ON ref_cls.oid = c.confrelid
        JOIN pg_namespace ref_ns ON ref_ns.oid = ref_cls.relnamespace
        JOIN pg_attribute att ON att.attrelid = c.conrelid AND att.attnum = c.conkey[1]
        JOIN pg_attribute ref_att ON ref_att.attrelid = c.confrelid AND ref_att.attnum = c.confkey[1]
        WHERE c.contype = 'f'
          AND ns.nspname = 'public'
          AND ref_ns.nspname = 'public'
          AND c.confdeltype <> 'c'
          AND array_length(c.conkey, 1) = 1
          AND array_length(c.confkey, 1) = 1
          AND (cls.relname, att.attname, ref_cls.relname) IN (
              ('mysql_mysqlprojectbinding', 'project_id', 'projects_project'),
              ('mysql_mysqlprojectbinding', 'instance_id', 'mysql_mysqlinstance')
          )
    LOOP
        EXECUTE format(
            'ALTER TABLE %I.%I DROP CONSTRAINT %I, ADD CONSTRAINT %I FOREIGN KEY (%I) REFERENCES public.%I(%I) ON DELETE CASCADE%s',
            fk_record.schema_name,
            fk_record.table_name,
            fk_record.constraint_name,
            fk_record.constraint_name,
            fk_record.column_name,
            fk_record.referenced_table_name,
            fk_record.referenced_column_name,
            CASE
                WHEN fk_record.condeferrable AND fk_record.condeferred THEN ' DEFERRABLE INITIALLY DEFERRED'
                WHEN fk_record.condeferrable THEN ' DEFERRABLE INITIALLY IMMEDIATE'
                ELSE ''
            END
        );
    END LOOP;

    FOR fk_record IN
        SELECT
            ns.nspname AS schema_name,
            cls.relname AS table_name,
            c.conname AS constraint_name,
            att.attname AS column_name,
            ref_cls.relname AS referenced_table_name,
            ref_att.attname AS referenced_column_name,
            c.condeferrable,
            c.condeferred
        FROM pg_constraint c
        JOIN pg_class cls ON cls.oid = c.conrelid
        JOIN pg_namespace ns ON ns.oid = cls.relnamespace
        JOIN pg_class ref_cls ON ref_cls.oid = c.confrelid
        JOIN pg_namespace ref_ns ON ref_ns.oid = ref_cls.relnamespace
        JOIN pg_attribute att ON att.attrelid = c.conrelid AND att.attnum = c.conkey[1]
        JOIN pg_attribute ref_att ON ref_att.attrelid = c.confrelid AND ref_att.attnum = c.confkey[1]
        WHERE c.contype = 'f'
          AND ns.nspname = 'public'
          AND ref_ns.nspname = 'public'
          AND c.confdeltype = 'a'
          AND array_length(c.conkey, 1) = 1
          AND array_length(c.confkey, 1) = 1
          AND NOT att.attnotnull
          AND (cls.relname, att.attname, ref_cls.relname) IN (
              ('mysql_mysqlauditlog', 'instance_id', 'mysql_mysqlinstance'),
              ('mysql_mysqlauditlog', 'project_id', 'projects_project'),
              ('mysql_mysqlauditlog', 'operator_id', 'users_user')
          )
    LOOP
        EXECUTE format(
            'ALTER TABLE %I.%I DROP CONSTRAINT %I, ADD CONSTRAINT %I FOREIGN KEY (%I) REFERENCES public.%I(%I) ON DELETE SET NULL%s',
            fk_record.schema_name,
            fk_record.table_name,
            fk_record.constraint_name,
            fk_record.constraint_name,
            fk_record.column_name,
            fk_record.referenced_table_name,
            fk_record.referenced_column_name,
            CASE
                WHEN fk_record.condeferrable AND fk_record.condeferred THEN ' DEFERRABLE INITIALLY DEFERRED'
                WHEN fk_record.condeferrable THEN ' DEFERRABLE INITIALLY IMMEDIATE'
                ELSE ''
            END
        );
    END LOOP;
END $$;
"#;

pub async fn ensure_fk_on_delete_policies(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(FK_POLICY_SQL).execute(pool).await?;
    Ok(())
}

pub(crate) async fn delete_instance(
    AuthenticatedHttpUser(caller): AuthenticatedHttpUser,
    State(state): State<Arc<MySqlPluginState>>,
    Path(instance_id): Path<i64>,
) -> Response {
    if let Err((status, message)) =
        require_mysql_permission(&state.pool, &caller, "mysql.manage", None).await
    {
        return error_response(status, message);
    }
    let instance = match fetch_instance_by_id(&state.pool, instance_id).await {
        Ok(record) => record,
        Err((status, message)) => return error_response(status, message),
    };
    let mut transaction = match state.pool.begin().await {
        Ok(tx) => tx,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("开启删除 MySQL 实例事务失败：{error}"),
            );
        }
    };
    if let Err(error) = sqlx::query(
        "UPDATE public.mysql_mysqlauditlog SET instance_id = NULL WHERE instance_id = $1",
    )
    .bind(instance_id)
    .execute(&mut *transaction)
    .await
    {
        let _ = transaction.rollback().await;
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("解除 MySQL 审计日志关联失败：{error}"),
        );
    }
    if let Err(error) =
        sqlx::query("DELETE FROM public.mysql_mysqlprojectbinding WHERE instance_id = $1")
            .bind(instance_id)
            .execute(&mut *transaction)
            .await
    {
        let _ = transaction.rollback().await;
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("清理 MySQL 项目绑定失败：{error}"),
        );
    }
    if let Err(error) = sqlx::query("DELETE FROM public.mysql_mysqlinstance WHERE id = $1")
        .bind(instance_id)
        .execute(&mut *transaction)
        .await
    {
        let _ = transaction.rollback().await;
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("删除 MySQL 实例失败：{error}"),
        );
    }
    if let Err(error) = transaction.commit().await {
        return error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("提交删除 MySQL 实例事务失败：{error}"),
        );
    }
    let truncated_database: String = instance.default_database.chars().take(128).collect();
    let _ = sqlx::query(
        "INSERT INTO public.mysql_mysqlauditlog
         (instance_id, instance_slug, project_id, operator_id, source, database_name,
          action, sql_preview, row_count, elapsed_ms, succeeded, error_message, created_at)
         VALUES (NULL, $1, NULL, $2, 'console', $3, 'instance.delete', '', 0, 0, true, '', NOW())",
    )
    .bind(&instance.slug)
    .bind(caller.id)
    .bind(&truncated_database)
    .execute(&state.pool)
    .await;
    StatusCode::NO_CONTENT.into_response()
}
