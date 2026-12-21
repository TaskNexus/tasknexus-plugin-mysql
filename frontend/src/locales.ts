export const mysqlLocale = {
  zh: {
    pluginNav: {
      group: '云原生',
      mysql: 'MySQL',
    },
    console: {
      title: 'MySQL 只读查询台',
      description: '浏览已授权实例、数据库与表结构，安全执行只读 SQL 查询（仅允许 SELECT / SHOW / DESCRIBE / EXPLAIN）',
      noInstanceTitle: '尚未接入 MySQL 实例',
      noInstanceDescription: '请先在「插件配置 → MySQL」中接入数据库实例并配置项目授权。',
    },
  },
  en: {
    pluginNav: {
      group: 'Cloud Native',
      mysql: 'MySQL',
    },
    console: {
      title: 'MySQL Read-only Console',
      description: 'Inspect authorized MySQL databases and schemas and run safe read-only SQL queries',
      noInstanceTitle: 'No MySQL Instance Connected',
      noInstanceDescription: 'Configure a MySQL instance and project database bindings in plugin settings first.',
    },
  },
}

export const mysqlSettingsLocale = {
  zh: {
    nav: {
      general: '实例接入与授权',
      project: 'MySQL',
    },
    generalTitle: 'MySQL 实例接入与项目库授权',
    generalDescription: '加密托管多环境 MySQL 只读凭据，统一为其他插件及项目提供隔离的数据库查询能力。',
    projectTitle: 'MySQL 数据库授权',
    projectDescription: '查看当前项目已授权访问的 MySQL 实例与数据库白名单。',
  },
  en: {
    nav: {
      general: 'Instances & Access',
      project: 'MySQL',
    },
    generalTitle: 'MySQL Instances & Database Bindings',
    generalDescription: 'Manage encrypted read-only MySQL credentials and per-project database allowlists.',
    projectTitle: 'MySQL Database Access',
    projectDescription: 'Inspect authorized MySQL instances and database allowlists for this project.',
  },
}
