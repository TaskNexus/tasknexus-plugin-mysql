import { useEffect, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import {
  Badge,
  Button,
  Card,
  EmptyState,
  Loading,
  PageBody,
  PageHeader,
  SearchInput,
  Select,
  Textarea,
  errorMessage,
  toast,
  useCurrentProjectId,
  usePermission,
} from '@tasknexus/plugin-sdk'
import { mysqlApi, mysqlKeys, type MySQLQueryResult } from '@/service/mysql-api'

function formatCellValue(value: unknown): string {
  if (value === null || value === undefined) {
    return 'NULL'
  }
  if (typeof value === 'object') {
    return JSON.stringify(value)
  }
  return String(value)
}

export default function MySQLConsolePage() {
  const projectId = useCurrentProjectId()
  const canQuery = usePermission('mysql.query')

  const [selectedInstanceId, setSelectedInstanceId] = useState<number | null>(null)
  const [selectedDatabase, setSelectedDatabase] = useState('')
  const [selectedTable, setSelectedTable] = useState('')
  const [tableKeyword, setTableKeyword] = useState('')
  const [sqlText, setSqlText] = useState('SHOW TABLES')
  const [maxRows, setMaxRows] = useState('200')
  const [queryResult, setQueryResult] = useState<MySQLQueryResult | null>(null)

  const instancesQuery = useQuery({
    queryKey: mysqlKeys.instances(projectId),
    queryFn: () => mysqlApi.listInstances(projectId),
  })

  const instances = (instancesQuery.data ?? []).filter((item) => item.enabled)

  useEffect(() => {
    if (instances.length === 0) {
      setSelectedInstanceId(null)
      return
    }
    if (!selectedInstanceId || !instances.some((item) => item.id === selectedInstanceId)) {
      setSelectedInstanceId(instances[0].id)
    }
  }, [instances, selectedInstanceId])

  const activeInstance = instances.find((item) => item.id === selectedInstanceId) ?? null

  const databasesQuery = useQuery({
    queryKey: mysqlKeys.databases(selectedInstanceId ?? 0, projectId),
    queryFn: () => mysqlApi.listDatabases(selectedInstanceId!, projectId),
    enabled: Boolean(selectedInstanceId),
  })

  const databases = databasesQuery.data ?? []

  useEffect(() => {
    if (!activeInstance) {
      setSelectedDatabase('')
      return
    }
    if (selectedDatabase && databases.includes(selectedDatabase)) {
      return
    }
    if (activeInstance.default_database && databases.includes(activeInstance.default_database)) {
      setSelectedDatabase(activeInstance.default_database)
    } else {
      setSelectedDatabase(databases[0] ?? activeInstance.default_database ?? '')
    }
  }, [activeInstance, databases, selectedDatabase])

  const tablesQuery = useQuery({
    queryKey: mysqlKeys.tables(selectedInstanceId ?? 0, selectedDatabase, projectId),
    queryFn: () => mysqlApi.listTables(selectedInstanceId!, selectedDatabase, projectId),
    enabled: Boolean(selectedInstanceId && selectedDatabase),
  })

  const columnsQuery = useQuery({
    queryKey: mysqlKeys.columns(selectedInstanceId ?? 0, selectedDatabase, selectedTable, projectId),
    queryFn: () => mysqlApi.describeTable(selectedInstanceId!, selectedDatabase, selectedTable, projectId),
    enabled: Boolean(selectedInstanceId && selectedDatabase && selectedTable),
  })

  const runQueryMutation = useMutation({
    mutationFn: () =>
      mysqlApi.executeQuery(
        selectedInstanceId!,
        selectedDatabase,
        sqlText,
        Number(maxRows) || 200,
        projectId,
      ),
    onSuccess: (result) => {
      setQueryResult(result)
    },
    onError: (error) => {
      toast.error(errorMessage(error, '执行只读 SQL 失败。'))
    },
  })

  const filteredTables = (tablesQuery.data ?? []).filter((table) =>
    tableKeyword.trim() ? table.name.toLowerCase().includes(tableKeyword.trim().toLowerCase()) : true,
  )

  return (
    <div className="flex min-h-full flex-col">
      <PageHeader
        title="MySQL 只读查询台"
        description="安全浏览已授权数据库表结构并执行只读 SQL 查询"
      >
        <div className="flex flex-wrap items-center gap-2">
          <div className="w-56">
            <Select
              size="small"
              value={selectedInstanceId ? String(selectedInstanceId) : ''}
              onChange={(value) => {
                setSelectedInstanceId(Number(value))
                setSelectedDatabase('')
                setSelectedTable('')
                setQueryResult(null)
              }}
              options={instances.map((item) => ({
                value: String(item.id),
                label: `${item.name} (${item.slug})`,
              }))}
              placeholder="选择 MySQL 实例"
            />
          </div>
          <div className="w-48">
            <Select
              size="small"
              value={selectedDatabase}
              onChange={(value) => {
                setSelectedDatabase(String(value))
                setSelectedTable('')
                setQueryResult(null)
              }}
              options={databases.map((name) => ({ value: name, label: name }))}
              placeholder="选择数据库"
            />
          </div>
        </div>
      </PageHeader>

      <PageBody>
        {instancesQuery.isLoading ? (
          <Loading label="正在加载 MySQL 实例列表..." />
        ) : instances.length === 0 ? (
          <EmptyState
            title="尚未接入可用的 MySQL 实例"
            description="请先在「插件配置 → MySQL」中接入数据库实例并完成项目授权。"
          />
        ) : (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            <Card className="flex flex-col gap-3 p-4 lg:col-span-4">
              <div className="flex items-center justify-between">
                <span className="system-sm-semibold text-text-primary">
                  数据表 ({filteredTables.length})
                </span>
                {selectedDatabase ? (
                  <Badge tone="blue" size="small">
                    {selectedDatabase}
                  </Badge>
                ) : null}
              </div>
              <SearchInput value={tableKeyword} onChange={setTableKeyword} placeholder="过滤表名..." />
              {tablesQuery.isLoading ? (
                <Loading label="加载表列表..." />
              ) : (
                <div className="flex max-h-[340px] flex-col gap-1 overflow-auto">
                  {filteredTables.map((table) => {
                    const active = selectedTable === table.name
                    return (
                      <button
                        key={table.name}
                        type="button"
                        onClick={() => {
                          setSelectedTable(table.name)
                          setSqlText(`SELECT * FROM \`${table.name}\` LIMIT 50`)
                        }}
                        className={`flex items-center justify-between rounded-md px-2.5 py-1.5 text-left text-xs transition-colors ${
                          active
                            ? 'bg-state-accent-active text-text-accent'
                            : 'text-text-primary hover:bg-state-base-hover'
                        }`}
                      >
                        <span className="truncate font-medium">{table.name}</span>
                        <span className="shrink-0 text-text-tertiary tabular-nums">
                          ~{table.estimated_rows}
                        </span>
                      </button>
                    )
                  })}
                </div>
              )}

              {selectedTable ? (
                <div className="border-t border-divider-regular pt-3">
                  <div className="mb-2 flex items-center justify-between">
                    <span className="system-xs-semibold text-text-primary">字段结构 · {selectedTable}</span>
                  </div>
                  {columnsQuery.isLoading ? (
                    <Loading label="加载字段..." />
                  ) : (
                    <div className="flex max-h-[240px] flex-col gap-1 overflow-auto text-xs">
                      {(columnsQuery.data ?? []).map((column) => (
                        <div
                          key={column.name}
                          className="flex items-center justify-between gap-2 rounded bg-background-section px-2 py-1"
                        >
                          <span className="truncate text-text-primary">{column.name}</span>
                          <div className="flex items-center gap-1.5">
                            {column.key ? (
                              <Badge tone="blue" size="small">
                                {column.key}
                              </Badge>
                            ) : null}
                            <span className="text-text-tertiary">{column.type}</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ) : null}
            </Card>

            <div className="flex flex-col gap-4 lg:col-span-8">
              <Card className="flex flex-col gap-3 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="system-sm-semibold text-text-primary">只读 SQL 查询</span>
                  <div className="flex items-center gap-2">
                    <div className="w-32">
                      <Select
                        size="small"
                        value={maxRows}
                        onChange={(value) => setMaxRows(String(value))}
                        options={[
                          { value: '50', label: '最多 50 行' },
                          { value: '200', label: '最多 200 行' },
                          { value: '500', label: '最多 500 行' },
                          { value: '1000', label: '最多 1000 行' },
                        ]}
                      />
                    </div>
                    <Button
                      size="small"
                      variant="primary"
                      disabled={!canQuery || !selectedInstanceId || !sqlText.trim()}
                      loading={runQueryMutation.isPending}
                      onClick={() => runQueryMutation.mutate()}
                    >
                      执行查询
                    </Button>
                  </div>
                </div>
                <Textarea
                  mono
                  rows={5}
                  value={sqlText}
                  onChange={(event) => setSqlText(event.target.value)}
                  placeholder="输入 SELECT / SHOW / DESCRIBE / EXPLAIN 语句..."
                />
              </Card>

              <Card className="flex flex-col gap-3 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="system-sm-semibold text-text-primary">查询结果</span>
                  {queryResult ? (
                    <div className="flex items-center gap-2 text-xs text-text-secondary tabular-nums">
                      <Badge tone="gray" size="small">
                        {queryResult.row_count} 行{queryResult.truncated ? '（已截断）' : ''}
                      </Badge>
                      <span>耗时 {queryResult.elapsed_ms}ms</span>
                    </div>
                  ) : null}
                </div>
                {!queryResult ? (
                  <EmptyState title="尚未执行查询" description="点击左侧表名可快速生成查询语句，或直接输入只读 SQL 执行。" />
                ) : queryResult.columns.length === 0 ? (
                  <EmptyState title="查询成功，无返回列" />
                ) : (
                  <div className="max-h-[460px] overflow-auto rounded-lg border border-divider-regular">
                    <table className="w-full border-collapse text-left text-xs">
                      <thead className="sticky top-0 bg-background-section text-text-secondary">
                        <tr>
                          {queryResult.columns.map((column) => (
                            <th
                              key={column}
                              className="border-b border-divider-regular px-3 py-2 font-medium whitespace-nowrap"
                            >
                              {column}
                            </th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {queryResult.rows.map((row, rowIndex) => (
                          <tr
                            key={rowIndex}
                            className="border-b border-divider-subtle hover:bg-state-base-hover"
                          >
                            {queryResult.columns.map((column) => (
                              <td
                                key={column}
                                className="max-w-[320px] truncate px-3 py-1.5 text-text-primary tabular-nums"
                                title={formatCellValue(row[column])}
                              >
                                {formatCellValue(row[column])}
                              </td>
                            ))}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </Card>
            </div>
          </div>
        )}
      </PageBody>
    </div>
  )
}
