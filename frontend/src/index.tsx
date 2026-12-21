import { definePlugin } from '@tasknexus/plugin-sdk'
import { MySQLConsoleLayout } from '@/features/console/mysql-console-layout'
import MySQLConsolePage from '@/features/console/pages/mysql-console-page'
import { MySQLInstancesSettingsPanel } from '@/features/settings/mysql-instances-settings'
import { MySQLProjectSettingsPanel } from '@/features/settings/mysql-project-settings'
import { mysqlLocale, mysqlSettingsLocale } from '@/locales'
import './style.css'

const mysqlPlugin = definePlugin({
  id: 'mysql',
  version: __TASKNEXUS_PLUGIN_VERSION__,
  routes: [
    {
      path: 'mysql',
      element: <MySQLConsoleLayout />,
      children: [
        {
          index: true,
          handle: { name: 'mysql-console' },
          element: <MySQLConsolePage />,
        },
      ],
    },
  ],
  navigation: [
    {
      id: 'mysql',
      labelKey: 'pluginNav.group',
      namespace: 'mysql',
      order: 46,
      items: [
        {
          id: 'mysql',
          to: '/mysql',
          labelKey: 'pluginNav.mysql',
          namespace: 'mysql',
          icon: 'icon-[ri--database-2-line]',
          activeIcon: 'icon-[ri--database-2-fill]',
          routeNames: ['mysql-console'],
          keywords: 'mysql sql database query readonly table',
          permission: 'mysql.view',
        },
      ],
    },
  ],
  settings: {
    general: [
      {
        key: 'general',
        labelKey: 'nav.general',
        titleKey: 'generalTitle',
        descriptionKey: 'generalDescription',
        namespace: 'mysqlSettings',
        icon: 'icon-[ri--database-2-line]',
        wide: true,
        component: MySQLInstancesSettingsPanel,
      },
    ],
    project: [
      {
        key: 'mysql',
        labelKey: 'nav.project',
        titleKey: 'projectTitle',
        descriptionKey: 'projectDescription',
        namespace: 'mysqlSettings',
        icon: 'icon-[ri--database-2-line]',
        group: 'integration',
        wide: true,
        component: MySQLProjectSettingsPanel,
      },
    ],
  },
  permissionGroups: [
    {
      key: 'mysql',
      labelZh: 'MySQL 数据库只读运维',
      labelEn: 'MySQL Read-only Operations',
      permissions: [
        {
          key: 'mysql.view',
          defaultRole: 'REPORTER',
          labelZh: '查看已授权 MySQL 实例、数据库与表结构',
          labelEn: 'View authorized MySQL instances, databases, and table schemas',
        },
        {
          key: 'mysql.query',
          defaultRole: 'DEVELOPER',
          labelZh: '执行只读 SQL 查询（SELECT / SHOW / EXPLAIN）',
          labelEn: 'Execute read-only SQL queries',
        },
        {
          key: 'mysql.manage',
          defaultRole: 'OWNER',
          labelZh: '管理 MySQL 实例凭据、连接测试与项目库白名单授权',
          labelEn: 'Manage MySQL instances, credentials, and project database bindings',
        },
      ],
    },
  ],
  locales: {
    zh: {
      mysql: mysqlLocale.zh,
      mysqlSettings: mysqlSettingsLocale.zh,
    },
    en: {
      mysql: mysqlLocale.en,
      mysqlSettings: mysqlSettingsLocale.en,
    },
  },
})

export default mysqlPlugin
