import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router'
import {
  Badge,
  Button,
  EmptyState,
  Panel,
  SettingsQueryGuard,
  SettingsSection,
  buildPluginConfigPath,
  usePermission,
  type PluginProjectSettingsSectionProps,
} from '@tasknexus/plugin-sdk'
import { mysqlApi, mysqlKeys } from '@/service/mysql-api'

export function MySQLProjectSettingsPanel({ projectId }: PluginProjectSettingsSectionProps) {
  const { t } = useTranslation('mysqlSettings')
  const navigate = useNavigate()
  const canManage = usePermission('mysql.manage')
  const canViewConsole = usePermission('mysql.view')

  const bindingsQuery = useQuery({
    queryKey: mysqlKeys.bindings(projectId),
    queryFn: () => mysqlApi.listBindings(projectId),
  })

  const bindings = bindingsQuery.data ?? []
  const adminConfigPath = buildPluginConfigPath('mysql')

  return (
    <SettingsQueryGuard
      isLoading={bindingsQuery.isLoading}
      isError={bindingsQuery.isError}
      error={bindingsQuery.error}
      errorTitle={t('project.loadFailed')}
      onRetry={() => {
        void bindingsQuery.refetch()
      }}
    >
      <SettingsSection
        icon="icon-[ri--database-2-line]"
        iconTone="accent"
        title={t('project.sectionTitle')}
        description={t('project.sectionDescription')}
        badge={
          <Badge tone="gray" size="small" className="tabular-nums">
            {bindings.length}
          </Badge>
        }
        actions={
          <>
            {canViewConsole && bindings.length > 0 ? (
              <Button size="small" variant="secondary" onClick={() => navigate('/mysql')}>
                <span className="icon-[ri--terminal-box-line] size-3.5" />
                {t('project.openConsole')}
              </Button>
            ) : null}
            {canManage ? (
              <Button size="small" variant="secondary" onClick={() => navigate(adminConfigPath)}>
                <span className="icon-[ri--settings-3-line] size-3.5" />
                {t('project.manageAction')}
              </Button>
            ) : null}
          </>
        }
      >
        {bindings.length === 0 ? (
          <EmptyState
            icon="icon-[ri--database-2-line]"
            title={t('project.emptyTitle')}
            description={
              canManage ? t('project.emptyAdminDescription') : t('project.emptyDescription')
            }
            action={
              canManage ? (
                <Button size="small" variant="primary" onClick={() => navigate(adminConfigPath)}>
                  <span className="icon-[ri--settings-3-line] size-3.5" />
                  {t('project.manageAction')}
                </Button>
              ) : undefined
            }
          />
        ) : (
          <div className="grid grid-cols-1 gap-3.5 md:grid-cols-2 2xl:grid-cols-3">
            {bindings.map((binding) => (
              <Panel key={binding.id} className="flex flex-col gap-3 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                    <span className="truncate text-text-primary system-md-semibold">
                      {binding.instance_name}
                    </span>
                    <Badge tone="gray" size="small">
                      {binding.instance_slug}
                    </Badge>
                  </div>
                  <Badge tone={binding.allow_custom_sql ? 'green' : 'gray'} size="small">
                    {binding.allow_custom_sql ? t('project.allowCustomSql') : t('project.serviceOnly')}
                  </Badge>
                </div>

                <div className="flex flex-col gap-2 text-text-secondary system-xs-regular">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-text-tertiary">{t('project.allowedDatabasesLabel')}</span>
                    {(binding.allowed_databases.length > 0 ? binding.allowed_databases : ['*']).map(
                      (database) => (
                        <Badge key={database} tone="blue" size="small">
                          {database}
                        </Badge>
                      ),
                    )}
                  </div>
                  {binding.default_database ? (
                    <div className="flex items-center gap-1.5">
                      <span className="text-text-tertiary">
                        {t('project.defaultDatabaseLabel')}
                      </span>
                      <Badge tone="accent" size="small">
                        {binding.default_database}
                      </Badge>
                    </div>
                  ) : null}
                </div>
              </Panel>
            ))}
          </div>
        )}
      </SettingsSection>
    </SettingsQueryGuard>
  )
}
