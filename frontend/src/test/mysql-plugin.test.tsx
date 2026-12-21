import { describe, expect, it, vi } from 'vitest'
import { http } from '@tasknexus/plugin-sdk'
import mysqlPlugin from '@/index'
import { mysqlApi } from '@/service/mysql-api'

describe('mysqlPlugin', () => {
  it('declares routes, navigation, settings, and permissions', () => {
    expect(mysqlPlugin.id).toBe('mysql')
    expect(mysqlPlugin.routes).toHaveLength(1)
    expect(mysqlPlugin.navigation?.[0]?.items[0]?.to).toBe('/mysql')
    expect(mysqlPlugin.settings?.general).toHaveLength(1)
    expect(mysqlPlugin.settings?.project).toHaveLength(1)
    expect(mysqlPlugin.permissionGroups?.[0]?.permissions).toHaveLength(3)
  })

  it('calls REST endpoints with /api/mysql/ prefix', async () => {
    const getSpy = vi.spyOn(http, 'get').mockResolvedValueOnce({ data: { results: [] } } as never)
    await mysqlApi.listInstances(5)
    expect(getSpy).toHaveBeenCalledWith('/api/mysql/instances/', { params: { project_id: 5 } })
    getSpy.mockRestore()

    const postSpy = vi.spyOn(http, 'post').mockResolvedValueOnce({
      data: { database: 'gem_game', columns: ['id'], rows: [], row_count: 0, truncated: false, max_rows: 100, elapsed_ms: 4 },
    } as never)
    await mysqlApi.executeQuery(2, 'gem_game', 'SELECT 1', 100, 5)
    expect(postSpy).toHaveBeenCalledWith('/api/mysql/instances/2/query/', {
      database: 'gem_game',
      sql: 'SELECT 1',
      max_rows: 100,
      project_id: 5,
    })
    postSpy.mockRestore()
  })
})
