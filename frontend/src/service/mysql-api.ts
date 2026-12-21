import { http, listOf, type Paginated } from '@tasknexus/plugin-sdk'

export type MySQLEnvironment = '' | 'dev' | 'test' | 'staging' | 'prod'
export type MySQLSslMode = 'disabled' | 'preferred' | 'required'

export type MySQLInstance = {
  id: number
  name: string
  slug: string
  environment: MySQLEnvironment
  host: string
  port: number
  username: string
  has_password: boolean
  default_database: string
  charset: string
  ssl_mode: MySQLSslMode
  connect_timeout: number
  read_timeout: number
  max_rows: number
  is_default: boolean
  enabled: boolean
  description: string
  last_version: string
  last_latency_ms: number | null
  last_checked_at: string | null
  created_at: string
  updated_at: string
}

export type MySQLInstancePayload = {
  name: string
  slug: string
  environment: MySQLEnvironment
  host: string
  port: number
  username: string
  password?: string
  default_database: string
  charset: string
  ssl_mode: MySQLSslMode
  connect_timeout: number
  read_timeout: number
  max_rows: number
  is_default: boolean
  enabled: boolean
  description: string
}

export type MySQLProjectBinding = {
  id: number
  project: number
  project_name: string
  instance: number
  instance_name: string
  instance_slug: string
  allowed_databases: string[]
  default_database: string
  allow_custom_sql: boolean
  created_at: string
  updated_at: string
}

export type MySQLProjectBindingPayload = {
  project: number
  instance: number
  allowed_databases: string[]
  default_database: string
  allow_custom_sql: boolean
}

export type MySQLTableInfo = {
  name: string
  table_type: string
  engine: string
  estimated_rows: number
  data_length: number
  comment: string
}

export type MySQLColumnInfo = {
  name: string
  type: string
  nullable: boolean
  key: string
  default: unknown
  extra: string
  comment: string
}

export type MySQLQueryResult = {
  database: string
  columns: string[]
  rows: Array<Record<string, unknown>>
  row_count: number
  truncated: boolean
  max_rows: number
  elapsed_ms: number
}

export type MySQLTestResult = {
  connected: boolean
  version: string
  latency_ms: number
  database_count: number
  databases: string[]
}

export const mysqlKeys = {
  all: ['mysql'] as const,
  instances: (projectId?: number | string | null) => ['mysql', 'instances', projectId ?? 'all'] as const,
  bindings: (projectId?: number | string | null) => ['mysql', 'bindings', projectId ?? 'all'] as const,
  databases: (instanceId: number, projectId?: number | string | null) =>
    ['mysql', 'databases', instanceId, projectId ?? 'all'] as const,
  tables: (instanceId: number, database: string, projectId?: number | string | null) =>
    ['mysql', 'tables', instanceId, database, projectId ?? 'all'] as const,
  columns: (instanceId: number, database: string, tableName: string, projectId?: number | string | null) =>
    ['mysql', 'columns', instanceId, database, tableName, projectId ?? 'all'] as const,
}

export const mysqlApi = {
  async listInstances(projectId?: number | string | null): Promise<MySQLInstance[]> {
    const params = projectId ? { project_id: projectId } : undefined
    const response = await http.get<Paginated<MySQLInstance> | MySQLInstance[]>('/api/mysql/instances/', {
      params,
    })
    return listOf(response.data)
  },
  async createInstance(payload: MySQLInstancePayload): Promise<MySQLInstance> {
    const response = await http.post<MySQLInstance>('/api/mysql/instances/', payload)
    return response.data
  },
  async updateInstance(instanceId: number, payload: Partial<MySQLInstancePayload>): Promise<MySQLInstance> {
    const response = await http.patch<MySQLInstance>(`/api/mysql/instances/${instanceId}/`, payload)
    return response.data
  },
  async deleteInstance(instanceId: number): Promise<void> {
    await http.delete(`/api/mysql/instances/${instanceId}/`)
  },
  async testInstance(instanceId: number): Promise<MySQLTestResult> {
    const response = await http.post<MySQLTestResult>(`/api/mysql/instances/${instanceId}/test/`)
    return response.data
  },
  async listDatabases(instanceId: number, projectId?: number | string | null): Promise<string[]> {
    const params = projectId ? { project_id: projectId } : undefined
    const response = await http.get<{ databases: string[] }>(`/api/mysql/instances/${instanceId}/databases/`, {
      params,
    })
    return response.data.databases ?? []
  },
  async listTables(
    instanceId: number,
    database: string,
    projectId?: number | string | null,
  ): Promise<MySQLTableInfo[]> {
    const params: Record<string, unknown> = { database }
    if (projectId) {
      params.project_id = projectId
    }
    const response = await http.get<{ tables: MySQLTableInfo[] }>(`/api/mysql/instances/${instanceId}/tables/`, {
      params,
    })
    return response.data.tables ?? []
  },
  async describeTable(
    instanceId: number,
    database: string,
    tableName: string,
    projectId?: number | string | null,
  ): Promise<MySQLColumnInfo[]> {
    const params: Record<string, unknown> = { database }
    if (projectId) {
      params.project_id = projectId
    }
    const response = await http.get<{ columns: MySQLColumnInfo[] }>(
      `/api/mysql/instances/${instanceId}/tables/${encodeURIComponent(tableName)}/columns/`,
      { params },
    )
    return response.data.columns ?? []
  },
  async executeQuery(
    instanceId: number,
    database: string,
    sql: string,
    maxRows?: number,
    projectId?: number | string | null,
  ): Promise<MySQLQueryResult> {
    const response = await http.post<MySQLQueryResult>(`/api/mysql/instances/${instanceId}/query/`, {
      database,
      sql,
      max_rows: maxRows,
      project_id: projectId ?? undefined,
    })
    return response.data
  },
  async listBindings(projectId?: number | string | null): Promise<MySQLProjectBinding[]> {
    const params = projectId ? { project_id: projectId } : undefined
    const response = await http.get<Paginated<MySQLProjectBinding> | MySQLProjectBinding[]>(
      '/api/mysql/bindings/',
      { params },
    )
    return listOf(response.data)
  },
  async createBinding(payload: MySQLProjectBindingPayload): Promise<MySQLProjectBinding> {
    const response = await http.post<MySQLProjectBinding>('/api/mysql/bindings/', payload)
    return response.data
  },
  async updateBinding(
    bindingId: number,
    payload: Partial<MySQLProjectBindingPayload>,
  ): Promise<MySQLProjectBinding> {
    const response = await http.patch<MySQLProjectBinding>(`/api/mysql/bindings/${bindingId}/`, payload)
    return response.data
  },
  async deleteBinding(bindingId: number): Promise<void> {
    await http.delete(`/api/mysql/bindings/${bindingId}/`)
  },
}
