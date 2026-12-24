import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Badge,
  Button,
  Drawer,
  EmptyState,
  Field,
  Input,
  Panel,
  PanelCollapse,
  ResourceToolbar,
  SecretField,
  Select,
  SettingSwitch,
  SettingsQueryGuard,
  SettingsSection,
  StatusDot,
  Tabs,
  Textarea,
  confirm,
  errorMessage,
  formatRelative,
  toast,
  useProjects,
  type BadgeTone,
  type PluginGeneralSettingsSectionProps,
} from '@tasknexus/plugin-sdk'
import {
  mysqlApi,
  mysqlKeys,
  type MySQLEnvironment,
  type MySQLInstance,
  type MySQLInstancePayload,
  type MySQLProjectBinding,
  type MySQLSslMode,
} from '@/service/mysql-api'

const ENVIRONMENT_TONE: Record<Exclude<MySQLEnvironment, ''>, BadgeTone> = {
  prod: 'red',
  staging: 'orange',
  test: 'blue',
  dev: 'gray',
}

type EnvironmentFilter = 'all' | Exclude<MySQLEnvironment, ''>

type InstanceFormState = {
  name: string
  slug: string
  environment: MySQLEnvironment
  host: string
  port: string
  username: string
  password: string
  default_database: string
  charset: string
  ssl_mode: MySQLSslMode
  connect_timeout: string
  read_timeout: string
  max_rows: string
  is_default: boolean
  enabled: boolean
  description: string
}

function createInitialInstanceForm(instance?: MySQLInstance): InstanceFormState {
  if (!instance) {
    return {
      name: '',
      slug: '',
      environment: '',
      host: '',
      port: '3306',
      username: '',
      password: '',
      default_database: '',
      charset: 'utf8mb4',
      ssl_mode: 'disabled',
      connect_timeout: '5',
      read_timeout: '15',
      max_rows: '500',
      is_default: false,
      enabled: true,
      description: '',
    }
  }
  return {
    name: instance.name,
    slug: instance.slug,
    environment: instance.environment,
    host: instance.host,
    port: String(instance.port),
    username: instance.username,
    password: '',
    default_database: instance.default_database,
    charset: instance.charset,
    ssl_mode: instance.ssl_mode,
    connect_timeout: String(instance.connect_timeout),
    read_timeout: String(instance.read_timeout),
    max_rows: String(instance.max_rows),
    is_default: instance.is_default,
    enabled: instance.enabled,
    description: instance.description,
  }
}

type BindingFormState = {
  project: string
  instance: string
  allowed_databases: string
  default_database: string
  allow_custom_sql: boolean
}

function createInitialBindingForm(binding?: MySQLProjectBinding): BindingFormState {
  if (!binding) {
    return {
      project: '',
      instance: '',
      allowed_databases: '*',
      default_database: '',
      allow_custom_sql: true,
    }
  }
  return {
    project: String(binding.project),
    instance: String(binding.instance),
    allowed_databases: binding.allowed_databases.join(', '),
    default_database: binding.default_database,
    allow_custom_sql: binding.allow_custom_sql,
  }
}

function parseAllowedDatabases(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((item) => item.trim())
    .filter(Boolean)
}

export function MySQLInstancesSettingsPanel(_props: PluginGeneralSettingsSectionProps) {
  const { t } = useTranslation('mysqlSettings')
  const queryClient = useQueryClient()
  const [activeTab, setActiveTab] = useState<'instances' | 'bindings'>('instances')
  const [instanceSearch, setInstanceSearch] = useState('')
  const [environmentFilter, setEnvironmentFilter] = useState<EnvironmentFilter>('all')
  const [bindingSearch, setBindingSearch] = useState('')
  const [testingId, setTestingId] = useState<number | null>(null)

  const [instanceDrawerOpen, setInstanceDrawerOpen] = useState(false)
  const [editingInstance, setEditingInstance] = useState<MySQLInstance | null>(null)
  const [instanceForm, setInstanceForm] = useState<InstanceFormState>(() => createInitialInstanceForm())

  const [bindingDrawerOpen, setBindingDrawerOpen] = useState(false)
  const [editingBinding, setEditingBinding] = useState<MySQLProjectBinding | null>(null)
  const [bindingForm, setBindingForm] = useState<BindingFormState>(() => createInitialBindingForm())

  const instancesQuery = useQuery({
    queryKey: mysqlKeys.instances(),
    queryFn: () => mysqlApi.listInstances(),
  })

  const bindingsQuery = useQuery({
    queryKey: mysqlKeys.bindings(),
    queryFn: () => mysqlApi.listBindings(),
  })

  const projectsQuery = useProjects()

  const saveInstanceMutation = useMutation({
    mutationFn: async () => {
      const payload: MySQLInstancePayload = {
        name: instanceForm.name.trim(),
        slug: instanceForm.slug.trim(),
        environment: instanceForm.environment,
        host: instanceForm.host.trim(),
        port: Number(instanceForm.port) || 3306,
        username: instanceForm.username.trim(),
        default_database: instanceForm.default_database.trim(),
        charset: instanceForm.charset.trim() || 'utf8mb4',
        ssl_mode: instanceForm.ssl_mode,
        connect_timeout: Number(instanceForm.connect_timeout) || 5,
        read_timeout: Number(instanceForm.read_timeout) || 15,
        max_rows: Number(instanceForm.max_rows) || 500,
        is_default: instanceForm.is_default,
        enabled: instanceForm.enabled,
        description: instanceForm.description.trim(),
      }
      if (instanceForm.password) {
        payload.password = instanceForm.password
      }
      if (editingInstance) {
        return mysqlApi.updateInstance(editingInstance.id, payload)
      }
      return mysqlApi.createInstance(payload)
    },
    onSuccess: () => {
      toast.success(editingInstance ? t('instances.updated') : t('instances.created'))
      setInstanceDrawerOpen(false)
      void queryClient.invalidateQueries({ queryKey: mysqlKeys.all })
    },
    onError: (error) => {
      toast.error(errorMessage(error, t('instances.saveFailed')))
    },
  })

  const deleteInstanceMutation = useMutation({
    mutationFn: (instanceId: number) => mysqlApi.deleteInstance(instanceId),
    onSuccess: () => {
      toast.success(t('instances.deleted'))
      void queryClient.invalidateQueries({ queryKey: mysqlKeys.all })
    },
    onError: (error) => {
      toast.error(errorMessage(error, t('instances.deleteFailed')))
    },
  })

  const testInstanceMutation = useMutation({
    mutationFn: (instanceId: number) => mysqlApi.testInstance(instanceId),
    onMutate: (instanceId) => {
      setTestingId(instanceId)
    },
    onSuccess: (result) => {
      toast.success(
        t('instances.testSuccess', {
          version: result.version,
          latency: result.latency_ms,
          count: result.database_count,
        }),
      )
      void queryClient.invalidateQueries({ queryKey: mysqlKeys.instances() })
    },
    onError: (error) => {
      toast.error(errorMessage(error, t('instances.testFailed')))
    },
    onSettled: () => {
      setTestingId(null)
    },
  })

  const saveBindingMutation = useMutation({
    mutationFn: async () => {
      const payload = {
        project: Number(bindingForm.project),
        instance: Number(bindingForm.instance),
        allowed_databases: parseAllowedDatabases(bindingForm.allowed_databases),
        default_database: bindingForm.default_database.trim(),
        allow_custom_sql: bindingForm.allow_custom_sql,
      }
      if (editingBinding) {
        return mysqlApi.updateBinding(editingBinding.id, payload)
      }
      return mysqlApi.createBinding(payload)
    },
    onSuccess: () => {
      toast.success(editingBinding ? t('bindings.updated') : t('bindings.created'))
      setBindingDrawerOpen(false)
      void queryClient.invalidateQueries({ queryKey: mysqlKeys.bindings() })
    },
    onError: (error) => {
      toast.error(errorMessage(error, t('bindings.saveFailed')))
    },
  })

  const deleteBindingMutation = useMutation({
    mutationFn: (bindingId: number) => mysqlApi.deleteBinding(bindingId),
    onSuccess: () => {
      toast.success(t('bindings.deleted'))
      void queryClient.invalidateQueries({ queryKey: mysqlKeys.bindings() })
    },
    onError: (error) => {
      toast.error(errorMessage(error, t('bindings.deleteFailed')))
    },
  })

  const instances = instancesQuery.data ?? []
  const bindings = bindingsQuery.data ?? []
  const projects = projectsQuery.data ?? []

  const filteredInstances = useMemo(() => {
    const keyword = instanceSearch.trim().toLowerCase()
    return instances.filter((instance) => {
      if (environmentFilter !== 'all' && instance.environment !== environmentFilter) {
        return false
      }
      if (!keyword) {
        return true
      }
      return (
        instance.name.toLowerCase().includes(keyword) ||
        instance.slug.toLowerCase().includes(keyword) ||
        instance.host.toLowerCase().includes(keyword)
      )
    })
  }, [instances, instanceSearch, environmentFilter])

  const filteredBindings = useMemo(() => {
    const keyword = bindingSearch.trim().toLowerCase()
    if (!keyword) {
      return bindings
    }
    return bindings.filter(
      (binding) =>
        binding.project_name.toLowerCase().includes(keyword) ||
        binding.instance_name.toLowerCase().includes(keyword) ||
        binding.instance_slug.toLowerCase().includes(keyword) ||
        binding.allowed_databases.some((database) => database.toLowerCase().includes(keyword)) ||
        binding.default_database.toLowerCase().includes(keyword),
    )
  }, [bindings, bindingSearch])

  const parsedPort = Number(instanceForm.port)
  const canSaveInstance =
    Boolean(instanceForm.name.trim()) &&
    Boolean(instanceForm.slug.trim()) &&
    Boolean(instanceForm.host.trim()) &&
    Boolean(instanceForm.username.trim()) &&
    Number.isInteger(parsedPort) &&
    parsedPort > 0 &&
    parsedPort <= 65535

  const canSaveBinding =
    Boolean(bindingForm.project) &&
    Boolean(bindingForm.instance) &&
    parseAllowedDatabases(bindingForm.allowed_databases).length > 0

  const openCreateInstance = () => {
    setEditingInstance(null)
    setInstanceForm(createInitialInstanceForm())
    setInstanceDrawerOpen(true)
  }

  const openEditInstance = (instance: MySQLInstance) => {
    setEditingInstance(instance)
    setInstanceForm(createInitialInstanceForm(instance))
    setInstanceDrawerOpen(true)
  }

  const openCreateBinding = () => {
    setEditingBinding(null)
    setBindingForm({
      ...createInitialBindingForm(),
      project: projects[0] ? String(projects[0].id) : '',
      instance: instances[0] ? String(instances[0].id) : '',
    })
    setBindingDrawerOpen(true)
  }

  const openEditBinding = (binding: MySQLProjectBinding) => {
    setEditingBinding(binding)
    setBindingForm(createInitialBindingForm(binding))
    setBindingDrawerOpen(true)
  }

  const handleDeleteInstance = async (instance: MySQLInstance) => {
    const confirmed = await confirm({
      title: t('instances.deleteConfirmTitle', { name: instance.name }),
      description: t('instances.deleteConfirmDescription'),
      confirmText: t('instances.deleteConfirmAction'),
      destructive: true,
    })
    if (confirmed) {
      deleteInstanceMutation.mutate(instance.id)
    }
  }

  const handleDeleteBinding = async (binding: MySQLProjectBinding) => {
    const confirmed = await confirm({
      title: t('bindings.deleteConfirmTitle', { project: binding.project_name }),
      description: t('bindings.deleteConfirmDescription', { instance: binding.instance_name }),
      confirmText: t('bindings.deleteConfirmAction'),
      destructive: true,
    })
    if (confirmed) {
      deleteBindingMutation.mutate(binding.id)
    }
  }

  const instanceSummary =
    filteredInstances.length === instances.length
      ? t('instances.totalSummary', { count: instances.length })
      : t('instances.filteredSummary', { shown: filteredInstances.length, total: instances.length })

  const bindingSummary =
    filteredBindings.length === bindings.length
      ? t('bindings.totalSummary', { count: bindings.length })
      : t('bindings.filteredSummary', { shown: filteredBindings.length, total: bindings.length })

  return (
    <SettingsQueryGuard
      isLoading={instancesQuery.isLoading || bindingsQuery.isLoading}
      isError={instancesQuery.isError || bindingsQuery.isError}
      error={instancesQuery.error ?? bindingsQuery.error}
      errorTitle={t('common.loadFailed')}
      onRetry={() => {
        void instancesQuery.refetch()
        void bindingsQuery.refetch()
      }}
    >
      <div className="flex flex-col gap-4">
        <Tabs
          value={activeTab}
          onChange={setActiveTab}
          items={[
            {
              value: 'instances',
              label: t('tabs.instances'),
              icon: 'icon-[ri--database-2-line]',
              badge: (
                <Badge tone="gray" size="small" className="tabular-nums">
                  {instances.length}
                </Badge>
              ),
            },
            {
              value: 'bindings',
              label: t('tabs.bindings'),
              icon: 'icon-[ri--shield-keyhole-line]',
              badge: (
                <Badge tone="gray" size="small" className="tabular-nums">
                  {bindings.length}
                </Badge>
              ),
            },
          ]}
        />

        {activeTab === 'instances' ? (
          <div className="flex flex-col gap-4">
            <ResourceToolbar
              search={instanceSearch}
              onSearchChange={setInstanceSearch}
              searchPlaceholder={t('instances.searchPlaceholder')}
              filters={
                <div className="w-36">
                  <Select
                    size="small"
                    value={environmentFilter}
                    onChange={(value) => setEnvironmentFilter(value as EnvironmentFilter)}
                    options={[
                      { value: 'all', label: t('instances.envFilterAll') },
                      { value: 'prod', label: 'PROD' },
                      { value: 'staging', label: 'STAGING' },
                      { value: 'test', label: 'TEST' },
                      { value: 'dev', label: 'DEV' },
                    ]}
                  />
                </div>
              }
              summary={instanceSummary}
              actions={
                <Button variant="primary" size="small" onClick={openCreateInstance}>
                  <span className="icon-[ri--add-line] size-3.5" />
                  {t('instances.add')}
                </Button>
              }
            />

            {instances.length === 0 ? (
              <Panel className="p-8">
                <EmptyState
                  icon="icon-[ri--database-2-line]"
                  title={t('instances.emptyTitle')}
                  description={t('instances.emptyDescription')}
                  action={
                    <Button variant="primary" size="small" onClick={openCreateInstance}>
                      <span className="icon-[ri--add-line] size-3.5" />
                      {t('instances.emptyAction')}
                    </Button>
                  }
                />
              </Panel>
            ) : filteredInstances.length === 0 ? (
              <Panel className="p-8">
                <EmptyState
                  icon="icon-[ri--search-line]"
                  title={t('instances.noMatchTitle')}
                  description={t('instances.noMatchDescription')}
                  action={
                    <Button
                      variant="secondary"
                      size="small"
                      onClick={() => {
                        setInstanceSearch('')
                        setEnvironmentFilter('all')
                      }}
                    >
                      {t('common.clearFilters')}
                    </Button>
                  }
                />
              </Panel>
            ) : (
              <div className="grid grid-cols-1 gap-3.5 md:grid-cols-2 2xl:grid-cols-3">
                {filteredInstances.map((instance) => (
                  <Panel key={instance.id} className="flex flex-col justify-between gap-3.5 p-4">
                    <div className="flex flex-col gap-2">
                      <div className="flex items-start justify-between gap-2">
                        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                          <StatusDot tone={instance.enabled ? 'success' : 'disabled'} />
                          <span className="truncate text-text-primary system-md-semibold">
                            {instance.name}
                          </span>
                          <Badge tone="gray" size="small">
                            {instance.slug}
                          </Badge>
                          {instance.environment ? (
                            <Badge tone={ENVIRONMENT_TONE[instance.environment]} size="small" uppercase>
                              {instance.environment}
                            </Badge>
                          ) : null}
                          {instance.is_default ? (
                            <Badge tone="accent" size="small">
                              {t('instances.defaultBadge')}
                            </Badge>
                          ) : null}
                          {!instance.enabled ? (
                            <Badge tone="gray" size="small">
                              {t('instances.disabledBadge')}
                            </Badge>
                          ) : null}
                        </div>
                      </div>

                      <div className="grid grid-cols-1 gap-1 text-text-secondary system-xs-regular tabular-nums sm:grid-cols-2">
                        <div className="flex items-center gap-1.5 truncate">
                          <span className="icon-[ri--server-line] size-3.5 shrink-0 text-text-quaternary" />
                          <span className="truncate">
                            {instance.host}:{instance.port}
                          </span>
                        </div>
                        <div className="flex items-center gap-1.5 truncate">
                          <span className="icon-[ri--user-line] size-3.5 shrink-0 text-text-quaternary" />
                          <span className="truncate">
                            {t('instances.usernameMeta', { value: instance.username })}
                          </span>
                        </div>
                        {instance.default_database ? (
                          <div className="flex items-center gap-1.5 truncate">
                            <span className="icon-[ri--database-2-line] size-3.5 shrink-0 text-text-quaternary" />
                            <span className="truncate">
                              {t('instances.defaultDatabaseMeta', {
                                value: instance.default_database,
                              })}
                            </span>
                          </div>
                        ) : null}
                        {instance.last_version ? (
                          <div className="flex items-center gap-1.5 truncate">
                            <span className="icon-[ri--information-line] size-3.5 shrink-0 text-text-quaternary" />
                            <span className="truncate">
                              {t('instances.versionMeta', { value: instance.last_version })}
                            </span>
                          </div>
                        ) : null}
                        {instance.last_latency_ms !== null ? (
                          <div className="flex items-center gap-1.5 truncate">
                            <span className="icon-[ri--pulse-line] size-3.5 shrink-0 text-text-quaternary" />
                            <span>
                              {t('instances.latencyMeta', { value: instance.last_latency_ms })}
                            </span>
                          </div>
                        ) : null}
                        {instance.last_checked_at ? (
                          <div className="flex items-center gap-1.5 truncate text-text-tertiary">
                            <span className="icon-[ri--time-line] size-3.5 shrink-0 text-text-quaternary" />
                            <span className="truncate">
                              {t('instances.lastCheckedMeta', {
                                value: formatRelative(instance.last_checked_at),
                              })}
                            </span>
                          </div>
                        ) : null}
                      </div>

                      {instance.description ? (
                        <p className="line-clamp-2 text-text-tertiary system-xs-regular">
                          {instance.description}
                        </p>
                      ) : null}
                    </div>

                    <div className="flex items-center justify-end gap-1.5 border-t-[0.5px] border-divider-subtle pt-3">
                      <Button
                        size="small"
                        variant="secondary"
                        loading={testingId === instance.id}
                        disabled={testingId !== null && testingId !== instance.id}
                        onClick={() => testInstanceMutation.mutate(instance.id)}
                      >
                        <span className="icon-[ri--plug-line] size-3.5" />
                        {t('instances.testConnection')}
                      </Button>
                      <Button size="small" variant="ghost" onClick={() => openEditInstance(instance)}>
                        {t('common.edit')}
                      </Button>
                      <Button
                        size="small"
                        variant="ghost"
                        tone="destructive"
                        onClick={() => void handleDeleteInstance(instance)}
                      >
                        {t('common.delete')}
                      </Button>
                    </div>
                  </Panel>
                ))}
              </div>
            )}
          </div>
        ) : (
          <div className="flex flex-col gap-4">
            <ResourceToolbar
              search={bindingSearch}
              onSearchChange={setBindingSearch}
              searchPlaceholder={t('bindings.searchPlaceholder')}
              summary={bindingSummary}
              actions={
                <Button
                  variant="primary"
                  size="small"
                  onClick={openCreateBinding}
                  disabled={instances.length === 0}
                >
                  <span className="icon-[ri--add-line] size-3.5" />
                  {t('bindings.add')}
                </Button>
              }
            />

            {bindings.length === 0 ? (
              <Panel className="p-8">
                <EmptyState
                  icon="icon-[ri--shield-keyhole-line]"
                  title={t('bindings.emptyTitle')}
                  description={
                    instances.length > 0
                      ? t('bindings.emptyDescription')
                      : t('bindings.emptyNoInstanceDescription')
                  }
                  action={
                    instances.length > 0 ? (
                      <Button variant="primary" size="small" onClick={openCreateBinding}>
                        <span className="icon-[ri--add-line] size-3.5" />
                        {t('bindings.emptyAction')}
                      </Button>
                    ) : (
                      <Button
                        variant="secondary"
                        size="small"
                        onClick={() => setActiveTab('instances')}
                      >
                        {t('bindings.emptyGoInstances')}
                      </Button>
                    )
                  }
                />
              </Panel>
            ) : filteredBindings.length === 0 ? (
              <Panel className="p-8">
                <EmptyState
                  icon="icon-[ri--search-line]"
                  title={t('bindings.noMatchTitle')}
                  description={t('bindings.noMatchDescription')}
                  action={
                    <Button variant="secondary" size="small" onClick={() => setBindingSearch('')}>
                      {t('common.clearFilters')}
                    </Button>
                  }
                />
              </Panel>
            ) : (
              <SettingsSection
                icon="icon-[ri--shield-keyhole-line]"
                iconTone="accent"
                title={t('bindings.sectionTitle')}
                description={t('bindings.sectionDescription')}
                badge={
                  <Badge tone="gray" size="small" className="tabular-nums">
                    {filteredBindings.length}
                  </Badge>
                }
                noPadding
              >
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse text-left">
                    <thead>
                      <tr className="border-b border-divider-subtle bg-background-section">
                        <th className="whitespace-nowrap px-5 py-2.5 text-text-tertiary system-xs-medium-uppercase">
                          {t('bindings.colProject')}
                        </th>
                        <th className="whitespace-nowrap px-4 py-2.5 text-text-tertiary system-xs-medium-uppercase">
                          {t('bindings.colInstance')}
                        </th>
                        <th className="whitespace-nowrap px-4 py-2.5 text-text-tertiary system-xs-medium-uppercase">
                          {t('bindings.colAllowedDatabases')}
                        </th>
                        <th className="whitespace-nowrap px-4 py-2.5 text-text-tertiary system-xs-medium-uppercase">
                          {t('bindings.colDefaultDatabase')}
                        </th>
                        <th className="whitespace-nowrap px-4 py-2.5 text-text-tertiary system-xs-medium-uppercase">
                          {t('bindings.colSqlPolicy')}
                        </th>
                        <th className="whitespace-nowrap px-5 py-2.5 text-right text-text-tertiary system-xs-medium-uppercase">
                          {t('bindings.colActions')}
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredBindings.map((binding) => (
                        <tr
                          key={binding.id}
                          className="border-b border-divider-subtle text-text-secondary transition-colors system-sm-regular last:border-b-0 hover:bg-background-default-hover"
                        >
                          <td className="whitespace-nowrap px-5 py-3 text-text-primary system-sm-medium">
                            {binding.project_name}
                          </td>
                          <td className="whitespace-nowrap px-4 py-3">
                            <div className="flex items-center gap-1.5">
                              <span className="text-text-primary system-sm-medium">
                                {binding.instance_name}
                              </span>
                              <Badge tone="gray" size="small">
                                {binding.instance_slug}
                              </Badge>
                            </div>
                          </td>
                          <td className="px-4 py-3">
                            {binding.allowed_databases.length > 0 ? (
                              <div className="flex flex-wrap gap-1">
                                {binding.allowed_databases.map((database) => (
                                  <Badge key={database} tone="blue" size="small">
                                    {database}
                                  </Badge>
                                ))}
                              </div>
                            ) : (
                              <span className="text-text-tertiary system-xs-regular">
                                {t('bindings.unconfigured')}
                              </span>
                            )}
                          </td>
                          <td className="whitespace-nowrap px-4 py-3 text-text-secondary system-xs-regular">
                            {binding.default_database || '-'}
                          </td>
                          <td className="whitespace-nowrap px-4 py-3">
                            <Badge tone={binding.allow_custom_sql ? 'green' : 'gray'} size="small">
                              {binding.allow_custom_sql
                                ? t('bindings.allowCustomSql')
                                : t('bindings.serviceOnly')}
                            </Badge>
                          </td>
                          <td className="whitespace-nowrap px-5 py-3 text-right">
                            <div className="flex items-center justify-end gap-1">
                              <Button
                                size="small"
                                variant="ghost"
                                onClick={() => openEditBinding(binding)}
                              >
                                {t('common.edit')}
                              </Button>
                              <Button
                                size="small"
                                variant="ghost"
                                tone="destructive"
                                onClick={() => void handleDeleteBinding(binding)}
                              >
                                {t('common.remove')}
                              </Button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </SettingsSection>
            )}
          </div>
        )}

        <Drawer
          open={instanceDrawerOpen}
          onOpenChange={setInstanceDrawerOpen}
          width={560}
          title={
            editingInstance
              ? t('instanceForm.editTitle', { name: editingInstance.name })
              : t('instanceForm.createTitle')
          }
          description={
            editingInstance
              ? t('instanceForm.editDescription')
              : t('instanceForm.createDescription')
          }
          footer={
            <>
              <Button
                size="small"
                variant="secondary"
                onClick={() => setInstanceDrawerOpen(false)}
              >
                {t('common.cancel')}
              </Button>
              <Button
                size="small"
                variant="primary"
                disabled={!canSaveInstance || saveInstanceMutation.isPending}
                loading={saveInstanceMutation.isPending}
                onClick={() => saveInstanceMutation.mutate()}
              >
                {t('common.save')}
              </Button>
            </>
          }
        >
          <div className="flex flex-col gap-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label={t('instanceForm.name')} required>
                <Input
                  value={instanceForm.name}
                  onChange={(event) =>
                    setInstanceForm((current) => ({ ...current, name: event.target.value }))
                  }
                  placeholder={t('instanceForm.namePlaceholder')}
                />
              </Field>
              <Field label={t('instanceForm.slug')} required>
                <Input
                  value={instanceForm.slug}
                  onChange={(event) =>
                    setInstanceForm((current) => ({ ...current, slug: event.target.value }))
                  }
                  placeholder={t('instanceForm.slugPlaceholder')}
                />
              </Field>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-[minmax(0,1fr)_110px_130px]">
              <Field label={t('instanceForm.host')} required>
                <Input
                  value={instanceForm.host}
                  onChange={(event) =>
                    setInstanceForm((current) => ({ ...current, host: event.target.value }))
                  }
                  placeholder={t('instanceForm.hostPlaceholder')}
                />
              </Field>
              <Field label={t('instanceForm.port')} required>
                <Input
                  type="number"
                  className="tabular-nums"
                  value={instanceForm.port}
                  onChange={(event) =>
                    setInstanceForm((current) => ({ ...current, port: event.target.value }))
                  }
                  placeholder={t('instanceForm.portPlaceholder')}
                />
              </Field>
              <Field label={t('instanceForm.environment')}>
                <Select
                  value={instanceForm.environment}
                  onChange={(value) =>
                    setInstanceForm((current) => ({
                      ...current,
                      environment: String(value) as MySQLEnvironment,
                    }))
                  }
                  options={[
                    { value: '', label: t('instanceForm.environmentUnset') },
                    { value: 'dev', label: 'DEV' },
                    { value: 'test', label: 'TEST' },
                    { value: 'staging', label: 'STAGING' },
                    { value: 'prod', label: 'PROD' },
                  ]}
                />
              </Field>
            </div>

            <Field label={t('instanceForm.username')} required>
              <Input
                value={instanceForm.username}
                onChange={(event) =>
                  setInstanceForm((current) => ({ ...current, username: event.target.value }))
                }
                placeholder={t('instanceForm.usernamePlaceholder')}
              />
            </Field>

            <SecretField
              label={t('instanceForm.password')}
              value={instanceForm.password}
              configured={Boolean(editingInstance?.has_password)}
              placeholder={t('instanceForm.passwordPlaceholder')}
              hint={editingInstance?.has_password ? t('instanceForm.passwordKeepHint') : undefined}
              onChange={(value) => setInstanceForm((current) => ({ ...current, password: value }))}
            />

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <Field label={t('instanceForm.defaultDatabase')}>
                <Input
                  value={instanceForm.default_database}
                  onChange={(event) =>
                    setInstanceForm((current) => ({
                      ...current,
                      default_database: event.target.value,
                    }))
                  }
                  placeholder={t('instanceForm.defaultDatabasePlaceholder')}
                />
              </Field>
              <Field label={t('instanceForm.sslMode')}>
                <Select
                  value={instanceForm.ssl_mode}
                  onChange={(value) =>
                    setInstanceForm((current) => ({
                      ...current,
                      ssl_mode: String(value) as MySQLSslMode,
                    }))
                  }
                  options={[
                    { value: 'disabled', label: t('instanceForm.sslDisabled') },
                    { value: 'preferred', label: t('instanceForm.sslPreferred') },
                    { value: 'required', label: t('instanceForm.sslRequired') },
                  ]}
                />
              </Field>
              <Field label={t('instanceForm.maxRows')}>
                <Input
                  type="number"
                  className="tabular-nums"
                  value={instanceForm.max_rows}
                  onChange={(event) =>
                    setInstanceForm((current) => ({ ...current, max_rows: event.target.value }))
                  }
                  placeholder={t('instanceForm.maxRowsPlaceholder')}
                />
              </Field>
            </div>

            <div className="rounded-xl border-[0.5px] border-components-panel-border bg-background-section">
              <PanelCollapse title={t('instanceForm.advancedTitle')} defaultOpen={false}>
                <div className="grid grid-cols-1 gap-3 pt-1 sm:grid-cols-3">
                  <Field label={t('instanceForm.charset')}>
                    <Input
                      value={instanceForm.charset}
                      onChange={(event) =>
                        setInstanceForm((current) => ({ ...current, charset: event.target.value }))
                      }
                      placeholder={t('instanceForm.charsetPlaceholder')}
                    />
                  </Field>
                  <Field label={t('instanceForm.connectTimeout')}>
                    <Input
                      type="number"
                      className="tabular-nums"
                      value={instanceForm.connect_timeout}
                      onChange={(event) =>
                        setInstanceForm((current) => ({
                          ...current,
                          connect_timeout: event.target.value,
                        }))
                      }
                      placeholder={t('instanceForm.connectTimeoutPlaceholder')}
                    />
                  </Field>
                  <Field label={t('instanceForm.readTimeout')}>
                    <Input
                      type="number"
                      className="tabular-nums"
                      value={instanceForm.read_timeout}
                      onChange={(event) =>
                        setInstanceForm((current) => ({
                          ...current,
                          read_timeout: event.target.value,
                        }))
                      }
                      placeholder={t('instanceForm.readTimeoutPlaceholder')}
                    />
                  </Field>
                </div>
              </PanelCollapse>
            </div>

            <div className="flex flex-col gap-2">
              <SettingSwitch
                compact
                title={t('instanceForm.enabledTitle')}
                description={t('instanceForm.enabledDescription')}
                checked={instanceForm.enabled}
                onChange={(checked) =>
                  setInstanceForm((current) => ({ ...current, enabled: checked }))
                }
              />
              <SettingSwitch
                compact
                title={t('instanceForm.isDefaultTitle')}
                description={t('instanceForm.isDefaultDescription')}
                checked={instanceForm.is_default}
                onChange={(checked) =>
                  setInstanceForm((current) => ({ ...current, is_default: checked }))
                }
              />
            </div>

            <Field label={t('instanceForm.description')}>
              <Textarea
                rows={2}
                value={instanceForm.description}
                onChange={(event) =>
                  setInstanceForm((current) => ({ ...current, description: event.target.value }))
                }
                placeholder={t('instanceForm.descriptionPlaceholder')}
              />
            </Field>
          </div>
        </Drawer>

        <Drawer
          open={bindingDrawerOpen}
          onOpenChange={setBindingDrawerOpen}
          width={560}
          title={editingBinding ? t('bindingForm.editTitle') : t('bindingForm.createTitle')}
          description={
            editingBinding ? t('bindingForm.editDescription') : t('bindingForm.createDescription')
          }
          footer={
            <>
              <Button
                size="small"
                variant="secondary"
                onClick={() => setBindingDrawerOpen(false)}
              >
                {t('common.cancel')}
              </Button>
              <Button
                size="small"
                variant="primary"
                disabled={!canSaveBinding || saveBindingMutation.isPending}
                loading={saveBindingMutation.isPending}
                onClick={() => saveBindingMutation.mutate()}
              >
                {t('common.save')}
              </Button>
            </>
          }
        >
          <div className="flex flex-col gap-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label={t('bindingForm.project')} required>
                <Select
                  value={bindingForm.project}
                  placeholder={t('bindingForm.projectPlaceholder')}
                  disabled={Boolean(editingBinding)}
                  onChange={(value) =>
                    setBindingForm((current) => ({ ...current, project: String(value) }))
                  }
                  options={projects.map((project) => ({
                    value: String(project.id),
                    label: project.name,
                  }))}
                />
              </Field>
              <Field label={t('bindingForm.instance')} required>
                <Select
                  value={bindingForm.instance}
                  placeholder={t('bindingForm.instancePlaceholder')}
                  disabled={Boolean(editingBinding)}
                  onChange={(value) =>
                    setBindingForm((current) => ({ ...current, instance: String(value) }))
                  }
                  options={instances.map((item) => ({
                    value: String(item.id),
                    label: `${item.name} (${item.slug})`,
                  }))}
                />
              </Field>
            </div>

            <Field
              label={t('bindingForm.allowedDatabases')}
              hint={t('bindingForm.allowedDatabasesHint')}
              required
            >
              <Textarea
                rows={3}
                value={bindingForm.allowed_databases}
                onChange={(event) =>
                  setBindingForm((current) => ({
                    ...current,
                    allowed_databases: event.target.value,
                  }))
                }
                placeholder={t('bindingForm.allowedDatabasesPlaceholder')}
              />
            </Field>

            <Field label={t('bindingForm.defaultDatabase')}>
              <Input
                value={bindingForm.default_database}
                onChange={(event) =>
                  setBindingForm((current) => ({
                    ...current,
                    default_database: event.target.value,
                  }))
                }
                placeholder={t('bindingForm.defaultDatabasePlaceholder')}
              />
            </Field>

            <SettingSwitch
              compact
              title={t('bindingForm.allowCustomSqlTitle')}
              description={t('bindingForm.allowCustomSqlDescription')}
              checked={bindingForm.allow_custom_sql}
              onChange={(checked) =>
                setBindingForm((current) => ({ ...current, allow_custom_sql: checked }))
              }
            />
          </div>
        </Drawer>
      </div>
    </SettingsQueryGuard>
  )
}
