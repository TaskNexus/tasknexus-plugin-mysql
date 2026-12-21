import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Badge,
  Button,
  Card,
  Dialog,
  EmptyState,
  Field,
  Input,
  Loading,
  SegmentedControl,
  Select,
  StatusDot,
  Switch,
  Textarea,
  errorMessage,
  formatRelative,
  toast,
  useProjects,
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

const ENVIRONMENT_TONE: Record<Exclude<MySQLEnvironment, ''>, 'red' | 'orange' | 'blue' | 'gray'> = {
  prod: 'red',
  staging: 'orange',
  test: 'blue',
  dev: 'gray',
}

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

export function MySQLInstancesSettingsPanel(_props: PluginGeneralSettingsSectionProps) {
  const queryClient = useQueryClient()
  const [activeTab, setActiveTab] = useState<'instances' | 'bindings'>('instances')
  const [instanceDialogOpen, setInstanceDialogOpen] = useState(false)
  const [editingInstance, setEditingInstance] = useState<MySQLInstance | null>(null)
  const [instanceForm, setInstanceForm] = useState<InstanceFormState>(() => createInitialInstanceForm())

  const [bindingDialogOpen, setBindingDialogOpen] = useState(false)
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
      toast.success(editingInstance ? '已更新 MySQL 实例配置。' : '已添加 MySQL 实例。')
      setInstanceDialogOpen(false)
      void queryClient.invalidateQueries({ queryKey: mysqlKeys.all })
    },
    onError: (error) => {
      toast.error(errorMessage(error, '保存 MySQL 实例失败。'))
    },
  })

  const deleteInstanceMutation = useMutation({
    mutationFn: (instanceId: number) => mysqlApi.deleteInstance(instanceId),
    onSuccess: () => {
      toast.success('已删除 MySQL 实例。')
      void queryClient.invalidateQueries({ queryKey: mysqlKeys.all })
    },
    onError: (error) => {
      toast.error(errorMessage(error, '删除 MySQL 实例失败。'))
    },
  })

  const testInstanceMutation = useMutation({
    mutationFn: (instanceId: number) => mysqlApi.testInstance(instanceId),
    onSuccess: (result) => {
      toast.success(`连接成功：MySQL ${result.version}（延迟 ${result.latency_ms}ms，共 ${result.database_count} 个库）`)
      void queryClient.invalidateQueries({ queryKey: mysqlKeys.instances() })
    },
    onError: (error) => {
      toast.error(errorMessage(error, '测试连接失败。'))
    },
  })

  const saveBindingMutation = useMutation({
    mutationFn: async () => {
      const allowedDatabases = bindingForm.allowed_databases
        .split(/[\n,]+/)
        .map((item) => item.trim())
        .filter(Boolean)
      const payload = {
        project: Number(bindingForm.project),
        instance: Number(bindingForm.instance),
        allowed_databases: allowedDatabases,
        default_database: bindingForm.default_database.trim(),
        allow_custom_sql: bindingForm.allow_custom_sql,
      }
      if (editingBinding) {
        return mysqlApi.updateBinding(editingBinding.id, payload)
      }
      return mysqlApi.createBinding(payload)
    },
    onSuccess: () => {
      toast.success(editingBinding ? '已更新项目授权。' : '已新增项目数据库授权。')
      setBindingDialogOpen(false)
      void queryClient.invalidateQueries({ queryKey: mysqlKeys.bindings() })
    },
    onError: (error) => {
      toast.error(errorMessage(error, '保存项目数据库授权失败。'))
    },
  })

  const deleteBindingMutation = useMutation({
    mutationFn: (bindingId: number) => mysqlApi.deleteBinding(bindingId),
    onSuccess: () => {
      toast.success('已移除项目授权。')
      void queryClient.invalidateQueries({ queryKey: mysqlKeys.bindings() })
    },
    onError: (error) => {
      toast.error(errorMessage(error, '移除项目授权失败。'))
    },
  })

  const instances = instancesQuery.data ?? []
  const bindings = bindingsQuery.data ?? []
  const projects = projectsQuery.data ?? []

  const openCreateInstance = () => {
    setEditingInstance(null)
    setInstanceForm(createInitialInstanceForm())
    setInstanceDialogOpen(true)
  }

  const openEditInstance = (instance: MySQLInstance) => {
    setEditingInstance(instance)
    setInstanceForm(createInitialInstanceForm(instance))
    setInstanceDialogOpen(true)
  }

  const openCreateBinding = () => {
    setEditingBinding(null)
    setBindingForm({
      ...createInitialBindingForm(),
      project: projects[0] ? String(projects[0].id) : '',
      instance: instances[0] ? String(instances[0].id) : '',
    })
    setBindingDialogOpen(true)
  }

  const openEditBinding = (binding: MySQLProjectBinding) => {
    setEditingBinding(binding)
    setBindingForm(createInitialBindingForm(binding))
    setBindingDialogOpen(true)
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <SegmentedControl
          value={activeTab}
          onChange={(value) => setActiveTab(value as 'instances' | 'bindings')}
          options={[
            { value: 'instances', label: `数据库实例 (${instances.length})` },
            { value: 'bindings', label: `项目库授权 (${bindings.length})` },
          ]}
        />
        {activeTab === 'instances' ? (
          <Button variant="primary" size="small" onClick={openCreateInstance}>
            接入 MySQL 实例
          </Button>
        ) : (
          <Button variant="primary" size="small" onClick={openCreateBinding} disabled={instances.length === 0}>
            新增项目授权
          </Button>
        )}
      </div>

      {activeTab === 'instances' ? (
        instancesQuery.isLoading ? (
          <Loading label="正在加载 MySQL 实例..." />
        ) : instances.length === 0 ? (
          <EmptyState
            title="暂未配置 MySQL 实例"
            description="接入只读账号的 MySQL 实例后，可在查询台及战斗服等下游插件中安全查询数据。"
            action={
              <Button variant="primary" size="small" onClick={openCreateInstance}>
                接入首个实例
              </Button>
            }
          />
        ) : (
          <div className="grid grid-cols-1 gap-3">
            {instances.map((instance) => (
              <Card key={instance.id} className="p-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="flex flex-col gap-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusDot tone={instance.enabled ? 'success' : 'disabled'} />
                      <span className="system-md-semibold text-text-primary">{instance.name}</span>
                      <Badge tone="gray" size="small">
                        {instance.slug}
                      </Badge>
                      {instance.environment ? (
                        <Badge tone={ENVIRONMENT_TONE[instance.environment]} size="small">
                          {instance.environment.toUpperCase()}
                        </Badge>
                      ) : null}
                      {instance.is_default ? (
                        <Badge tone="blue" size="small">
                          默认
                        </Badge>
                      ) : null}
                    </div>
                    <div className="flex flex-wrap items-center gap-3 text-xs text-text-secondary tabular-nums">
                      <span>
                        地址：{instance.host}:{instance.port}
                      </span>
                      <span>账号：{instance.username}</span>
                      {instance.default_database ? <span>默认库：{instance.default_database}</span> : null}
                      {instance.last_version ? <span>版本：{instance.last_version}</span> : null}
                      {instance.last_latency_ms !== null ? <span>延迟：{instance.last_latency_ms}ms</span> : null}
                      {instance.last_checked_at ? (
                        <span>最近检测：{formatRelative(instance.last_checked_at)}</span>
                      ) : null}
                    </div>
                    {instance.description ? (
                      <div className="text-xs text-text-tertiary">{instance.description}</div>
                    ) : null}
                  </div>
                  <div className="flex items-center gap-2">
                    <Button
                      size="small"
                      variant="secondary"
                      loading={testInstanceMutation.isPending && testInstanceMutation.variables === instance.id}
                      onClick={() => testInstanceMutation.mutate(instance.id)}
                    >
                      测试连接
                    </Button>
                    <Button size="small" variant="secondary" onClick={() => openEditInstance(instance)}>
                      编辑
                    </Button>
                    <Button
                      size="small"
                      variant="ghost"
                      onClick={() => {
                        if (window.confirm(`确定删除 MySQL 实例「${instance.name}」？`)) {
                          deleteInstanceMutation.mutate(instance.id)
                        }
                      }}
                    >
                      删除
                    </Button>
                  </div>
                </div>
              </Card>
            ))}
          </div>
        )
      ) : bindingsQuery.isLoading ? (
        <Loading label="正在加载项目授权..." />
      ) : bindings.length === 0 ? (
        <EmptyState
          title="尚未配置项目数据库授权"
          description="为项目绑定可见的 MySQL 实例和数据库白名单（支持通配符如 gem_*）。"
        />
      ) : (
        <div className="grid grid-cols-1 gap-3">
          {bindings.map((binding) => (
            <Card key={binding.id} className="p-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-col gap-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="system-md-semibold text-text-primary">{binding.project_name}</span>
                    <span className="text-xs text-text-tertiary">→</span>
                    <Badge tone="blue" size="small">
                      {binding.instance_name} ({binding.instance_slug})
                    </Badge>
                    {binding.allow_custom_sql ? (
                      <Badge tone="green" size="small">
                        允许自定义只读 SQL
                      </Badge>
                    ) : (
                      <Badge tone="gray" size="small">
                        仅限插件服务调用
                      </Badge>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-xs text-text-secondary">
                    <span>允许库：{binding.allowed_databases.join(', ') || '未配置'}</span>
                    {binding.default_database ? <span>默认库：{binding.default_database}</span> : null}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Button size="small" variant="secondary" onClick={() => openEditBinding(binding)}>
                    编辑
                  </Button>
                  <Button
                    size="small"
                    variant="ghost"
                    onClick={() => deleteBindingMutation.mutate(binding.id)}
                  >
                    移除
                  </Button>
                </div>
              </div>
            </Card>
          ))}
        </div>
      )}

      <Dialog
        open={instanceDialogOpen}
        onOpenChange={setInstanceDialogOpen}
        title={editingInstance ? `编辑实例 · ${editingInstance.name}` : '接入 MySQL 实例'}
      >
        <div className="flex flex-col gap-3">
          <div className="grid grid-cols-2 gap-3">
            <Field label="实例名称" required>
              <Input
                value={instanceForm.name}
                onChange={(event) => setInstanceForm((prev) => ({ ...prev, name: event.target.value }))}
                placeholder="例如：内网测试游戏库"
              />
            </Field>
            <Field label="实例标识 (slug)" required>
              <Input
                value={instanceForm.slug}
                onChange={(event) => setInstanceForm((prev) => ({ ...prev, slug: event.target.value }))}
                placeholder="例如：internal-game-db"
              />
            </Field>
          </div>

          <div className="grid grid-cols-3 gap-3">
            <Field label="主机地址 (Host)" required>
              <Input
                value={instanceForm.host}
                onChange={(event) => setInstanceForm((prev) => ({ ...prev, host: event.target.value }))}
                placeholder="192.168.110.212"
              />
            </Field>
            <Field label="端口" required>
              <Input
                value={instanceForm.port}
                onChange={(event) => setInstanceForm((prev) => ({ ...prev, port: event.target.value }))}
                placeholder="3306"
              />
            </Field>
            <Field label="环境">
              <Select
                value={instanceForm.environment}
                onChange={(value) =>
                  setInstanceForm((prev) => ({ ...prev, environment: String(value) as MySQLEnvironment }))
                }
                options={[
                  { value: '', label: '未标记' },
                  { value: 'dev', label: 'DEV' },
                  { value: 'test', label: 'TEST' },
                  { value: 'staging', label: 'STAGING' },
                  { value: 'prod', label: 'PROD' },
                ]}
              />
            </Field>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <Field label="用户名" required>
              <Input
                value={instanceForm.username}
                onChange={(event) => setInstanceForm((prev) => ({ ...prev, username: event.target.value }))}
                placeholder="推荐使用只读账号"
              />
            </Field>
            <Field label={editingInstance ? '密码（留空则保持不变）' : '密码'}>
              <Input
                type="password"
                value={instanceForm.password}
                onChange={(event) => setInstanceForm((prev) => ({ ...prev, password: event.target.value }))}
                placeholder={editingInstance?.has_password ? '已加密保存，如需修改请重新输入' : '输入数据库密码'}
              />
            </Field>
          </div>

          <div className="grid grid-cols-3 gap-3">
            <Field label="默认数据库">
              <Input
                value={instanceForm.default_database}
                onChange={(event) =>
                  setInstanceForm((prev) => ({ ...prev, default_database: event.target.value }))
                }
                placeholder="gem_game"
              />
            </Field>
            <Field label="SSL 模式">
              <Select
                value={instanceForm.ssl_mode}
                onChange={(value) =>
                  setInstanceForm((prev) => ({ ...prev, ssl_mode: String(value) as MySQLSslMode }))
                }
                options={[
                  { value: 'disabled', label: '禁用 SSL' },
                  { value: 'preferred', label: '优先 SSL' },
                  { value: 'required', label: '强制 SSL' },
                ]}
              />
            </Field>
            <Field label="单次最大行数">
              <Input
                value={instanceForm.max_rows}
                onChange={(event) => setInstanceForm((prev) => ({ ...prev, max_rows: event.target.value }))}
                placeholder="500"
              />
            </Field>
          </div>

          <Field label="备注说明">
            <Textarea
              rows={2}
              value={instanceForm.description}
              onChange={(event) => setInstanceForm((prev) => ({ ...prev, description: event.target.value }))}
              placeholder="可选说明该实例对应的环境或用途"
            />
          </Field>

          <div className="flex flex-wrap items-center gap-6">
            <Switch
              checked={instanceForm.enabled}
              onChange={(checked) => setInstanceForm((prev) => ({ ...prev, enabled: checked }))}
              label="启用实例"
            />
            <Switch
              checked={instanceForm.is_default}
              onChange={(checked) => setInstanceForm((prev) => ({ ...prev, is_default: checked }))}
              label="设为默认实例"
            />
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setInstanceDialogOpen(false)}>
              取消
            </Button>
            <Button
              variant="primary"
              loading={saveInstanceMutation.isPending}
              onClick={() => saveInstanceMutation.mutate()}
            >
              保存
            </Button>
          </div>
        </div>
      </Dialog>

      <Dialog
        open={bindingDialogOpen}
        onOpenChange={setBindingDialogOpen}
        title={editingBinding ? '编辑项目数据库授权' : '新增项目数据库授权'}
      >
        <div className="flex flex-col gap-3">
          <div className="grid grid-cols-2 gap-3">
            <Field label="项目" required>
              <Select
                value={bindingForm.project}
                disabled={Boolean(editingBinding)}
                onChange={(value) => setBindingForm((prev) => ({ ...prev, project: String(value) }))}
                options={projects.map((project) => ({ value: String(project.id), label: project.name }))}
              />
            </Field>
            <Field label="MySQL 实例" required>
              <Select
                value={bindingForm.instance}
                disabled={Boolean(editingBinding)}
                onChange={(value) => setBindingForm((prev) => ({ ...prev, instance: String(value) }))}
                options={instances.map((item) => ({ value: String(item.id), label: `${item.name} (${item.slug})` }))}
              />
            </Field>
          </div>
          <Field label="允许访问的数据库（逗号或换行分隔，支持通配符 *）" required>
            <Textarea
              rows={3}
              value={bindingForm.allowed_databases}
              onChange={(event) =>
                setBindingForm((prev) => ({ ...prev, allowed_databases: event.target.value }))
              }
              placeholder="gem_game, gem_config"
            />
          </Field>
          <Field label="默认数据库">
            <Input
              value={bindingForm.default_database}
              onChange={(event) =>
                setBindingForm((prev) => ({ ...prev, default_database: event.target.value }))
              }
              placeholder="gem_game"
            />
          </Field>
          <Switch
            checked={bindingForm.allow_custom_sql}
            onChange={(checked) => setBindingForm((prev) => ({ ...prev, allow_custom_sql: checked }))}
            label="允许在只读查询台与 MCP 中执行自定义 SQL"
          />
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setBindingDialogOpen(false)}>
              取消
            </Button>
            <Button
              variant="primary"
              loading={saveBindingMutation.isPending}
              onClick={() => saveBindingMutation.mutate()}
            >
              保存
            </Button>
          </div>
        </div>
      </Dialog>
    </div>
  )
}
