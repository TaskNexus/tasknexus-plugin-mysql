import { useQuery } from '@tanstack/react-query'
import {
  Badge,
  Card,
  EmptyState,
  Loading,
  type PluginProjectSettingsSectionProps,
} from '@tasknexus/plugin-sdk'
import { mysqlApi, mysqlKeys } from '@/service/mysql-api'

export function MySQLProjectSettingsPanel({ projectId }: PluginProjectSettingsSectionProps) {
  const bindingsQuery = useQuery({
    queryKey: mysqlKeys.bindings(projectId),
    queryFn: () => mysqlApi.listBindings(projectId),
  })

  if (bindingsQuery.isLoading) {
    return <Loading label="正在加载项目数据库授权..." />
  }

  const bindings = bindingsQuery.data ?? []
  if (bindings.length === 0) {
    return (
      <EmptyState
        title="当前项目暂未授权 MySQL 实例"
        description="请联系平台管理员在「插件配置 → MySQL → 项目库授权」中为当前项目配置可访问实例与库白名单。"
      />
    )
  }

  return (
    <div className="flex flex-col gap-3">
      {bindings.map((binding) => (
        <Card key={binding.id} className="p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <span className="system-md-semibold text-text-primary">{binding.instance_name}</span>
              <Badge tone="gray" size="small">
                {binding.instance_slug}
              </Badge>
            </div>
            <Badge tone={binding.allow_custom_sql ? 'green' : 'gray'} size="small">
              {binding.allow_custom_sql ? '支持自定义只读 SQL' : '仅限插件服务调用'}
            </Badge>
          </div>
          <div className="mt-2 flex flex-wrap gap-3 text-xs text-text-secondary">
            <span>允许库：{binding.allowed_databases.join(', ') || '*'}</span>
            {binding.default_database ? <span>默认库：{binding.default_database}</span> : null}
          </div>
        </Card>
      ))}
    </div>
  )
}
