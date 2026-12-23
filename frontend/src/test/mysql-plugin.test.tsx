import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import i18next from 'i18next'
import { initReactI18next } from 'react-i18next'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import * as pluginSdk from '@tasknexus/plugin-sdk'
import mysqlPlugin from '@/index'
import { MySQLInstancesSettingsPanel } from '@/features/settings/mysql-instances-settings'
import { MySQLProjectSettingsPanel } from '@/features/settings/mysql-project-settings'
import { mysqlLocale, mysqlSettingsLocale } from '@/locales'
import {
  mysqlApi,
  type MySQLInstance,
  type MySQLProjectBinding,
} from '@/service/mysql-api'

const sampleInstance: MySQLInstance = {
  id: 1,
  name: '内网测试库',
  slug: 'internal-game-db',
  environment: 'prod',
  host: '192.168.110.212',
  port: 3306,
  username: 'readonly',
  has_password: true,
  default_database: 'gem_game',
  charset: 'utf8mb4',
  ssl_mode: 'disabled',
  connect_timeout: 5,
  read_timeout: 15,
  max_rows: 500,
  is_default: true,
  enabled: true,
  description: '主业务只读实例',
  last_version: '8.0.36',
  last_latency_ms: 12,
  last_checked_at: '2026-01-01T00:00:00Z',
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
}

const sampleBinding: MySQLProjectBinding = {
  id: 10,
  project: 5,
  project_name: '项目 Alpha',
  instance: 1,
  instance_name: '内网测试库',
  instance_slug: 'internal-game-db',
  allowed_databases: ['gem_game', 'gem_config'],
  default_database: 'gem_game',
  allow_custom_sql: true,
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
}

beforeAll(async () => {
  await i18next.use(initReactI18next).init({
    lng: 'zh',
    fallbackLng: 'zh',
    resources: {
      zh: {
        mysql: mysqlLocale.zh,
        mysqlSettings: mysqlSettingsLocale.zh,
      },
    },
    interpolation: { escapeValue: false },
  })
})

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

function renderWithProviders(element: React.ReactElement) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  })
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>{element}</MemoryRouter>
    </QueryClientProvider>,
  )
}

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
    const getSpy = vi
      .spyOn(pluginSdk.http, 'get')
      .mockResolvedValueOnce({ data: { results: [] } } as never)
    await mysqlApi.listInstances(5)
    expect(getSpy).toHaveBeenCalledWith('/api/mysql/instances/', { params: { project_id: 5 } })

    const postSpy = vi.spyOn(pluginSdk.http, 'post').mockResolvedValueOnce({
      data: {
        database: 'gem_game',
        columns: ['id'],
        rows: [],
        row_count: 0,
        truncated: false,
        max_rows: 100,
        elapsed_ms: 4,
      },
    } as never)
    await mysqlApi.executeQuery(2, 'gem_game', 'SELECT 1', 100, 5)
    expect(postSpy).toHaveBeenCalledWith('/api/mysql/instances/2/query/', {
      database: 'gem_game',
      sql: 'SELECT 1',
      max_rows: 100,
      project_id: 5,
    })
  })
})

describe('MySQLInstancesSettingsPanel', () => {
  it('filters instances, opens advanced options in drawer, and confirms destructive deletes', async () => {
    vi.spyOn(mysqlApi, 'listInstances').mockResolvedValue([sampleInstance])
    vi.spyOn(mysqlApi, 'listBindings').mockResolvedValue([sampleBinding])
    const confirmSpy = vi.spyOn(pluginSdk, 'confirm').mockResolvedValue(true)
    const deleteInstanceSpy = vi.spyOn(mysqlApi, 'deleteInstance').mockResolvedValue()
    const deleteBindingSpy = vi.spyOn(mysqlApi, 'deleteBinding').mockResolvedValue()
    const createInstanceSpy = vi.spyOn(mysqlApi, 'createInstance').mockResolvedValue(sampleInstance)

    renderWithProviders(<MySQLInstancesSettingsPanel onDirtyChange={() => {}} />)

    await waitFor(() => {
      expect(screen.getByText('内网测试库')).toBeTruthy()
    })

    fireEvent.click(screen.getByRole('button', { name: '接入 MySQL 实例' }))
    const saveButton = screen.getByRole('button', { name: '保存' })
    expect((saveButton as HTMLButtonElement).disabled).toBe(true)

    fireEvent.change(screen.getByPlaceholderText('例如：内网测试游戏库'), {
      target: { value: '灰度库' },
    })
    fireEvent.change(screen.getByPlaceholderText('例如：internal-game-db'), {
      target: { value: 'staging-db' },
    })
    fireEvent.change(screen.getByPlaceholderText('192.168.110.212'), {
      target: { value: '10.0.0.8' },
    })
    fireEvent.change(screen.getByPlaceholderText('推荐使用只读账号'), {
      target: { value: 'ro_user' },
    })
    fireEvent.click(screen.getByRole('button', { name: '高级连接选项' }))
    fireEvent.change(screen.getByPlaceholderText('utf8mb4'), {
      target: { value: 'utf8mb4_unicode_ci' },
    })
    fireEvent.change(screen.getByPlaceholderText('5'), {
      target: { value: '8' },
    })
    fireEvent.change(screen.getByPlaceholderText('15'), {
      target: { value: '30' },
    })

    expect((saveButton as HTMLButtonElement).disabled).toBe(false)
    fireEvent.click(saveButton)

    await waitFor(() => {
      expect(createInstanceSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          name: '灰度库',
          slug: 'staging-db',
          host: '10.0.0.8',
          username: 'ro_user',
          charset: 'utf8mb4_unicode_ci',
          connect_timeout: 8,
          read_timeout: 30,
        }),
      )
    })

    fireEvent.click(screen.getByRole('button', { name: '删除' }))
    await waitFor(() => {
      expect(confirmSpy).toHaveBeenCalledWith(expect.objectContaining({ destructive: true }))
      expect(deleteInstanceSpy).toHaveBeenCalledWith(1)
    })

    fireEvent.click(screen.getByRole('tab', { name: /项目库授权/ }))
    await waitFor(() => {
      expect(screen.getByText('项目 Alpha')).toBeTruthy()
    })

    fireEvent.click(screen.getByRole('button', { name: '移除' }))
    await waitFor(() => {
      expect(confirmSpy).toHaveBeenCalledTimes(2)
      expect(deleteBindingSpy).toHaveBeenCalledWith(10)
    })
  })
})

describe('MySQLProjectSettingsPanel', () => {
  it('renders authorized bindings and admin jump action', async () => {
    vi.spyOn(mysqlApi, 'listBindings').mockResolvedValue([sampleBinding])

    renderWithProviders(<MySQLProjectSettingsPanel projectId="5" onDirtyChange={() => {}} />)

    await waitFor(() => {
      expect(screen.getByText('内网测试库')).toBeTruthy()
      expect(screen.getByText('支持自定义只读 SQL')).toBeTruthy()
      expect(screen.getByRole('button', { name: '管理实例与授权' })).toBeTruthy()
      expect(screen.getByRole('button', { name: '打开查询台' })).toBeTruthy()
    })
  })
})
