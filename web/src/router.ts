import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router'
import { loginPath, unlockLocation } from './api'
import { state, loadUser, loadSettings, loadCryptoStatus } from './store'
import { setLocale, t } from './i18n'
import { beginRouteLoading, endRouteLoading } from './loading'

declare module 'vue-router' {
  interface RouteMeta {
    public?: boolean
    titleKey?: string
    subtitleKey?: string
    tab?: string
    logTab?: string
  }
}

const Layout = () => import('./components/Layout.vue')
const NotFound = () => import('./views/NotFound.vue')

// 登录和安装使用裸路径；服务端用门禁入口门禁 Cookie 保护它们。
// 控制台页面使用裸路径，服务端仅对已登录请求返回 index.html。
const routes: RouteRecordRaw[] = [
  { path: '/login', component: () => import('./views/Login.vue'), meta: { public: true, titleKey: 'nav.login' } },
  { path: '/install', component: () => import('./views/Setup.vue'), meta: { public: true, titleKey: 'setup.title' } },
  // 数据库锁定时无需登录会话也能到达；回跳地址通过 query 传递。
  { path: '/unlock', component: () => import('./views/Unlock.vue'), meta: { public: true, titleKey: 'unlock.title' } },
  { path: '/recover', component: () => import('./views/Recover.vue'), meta: { public: true, titleKey: 'recover.title' } },
  {
    path: '/',
    component: Layout,
    redirect: '/dashboard',
    children: [
      { path: 'dashboard', component: () => import('./views/Dashboard.vue'), meta: { titleKey: 'nav.dashboard', subtitleKey: 'dashboard.expirySub' } },
      { path: 'certificates', component: () => import('./views/Certificates.vue'), meta: { titleKey: 'nav.certificates', subtitleKey: 'certs.subtitle' } },
      { path: 'tasks', component: () => import('./views/Tasks.vue'), meta: { titleKey: 'nav.tasks', subtitleKey: 'tasks.subtitle' } },
      { path: 'monitors', component: () => import('./views/Monitors.vue'), meta: { titleKey: 'nav.monitors', subtitleKey: 'monitors.subtitle' } },
      { path: 'dns', component: () => import('./views/Credentials.vue'), meta: { titleKey: 'nav.dns', subtitleKey: 'credentials.dnsSubtitle', tab: 'dns' } },
      { path: 'ca-configs', component: () => import('./views/CAConfigs.vue'), meta: { titleKey: 'nav.caConfigs', subtitleKey: 'ca.subtitle' } },
      { path: 'private-cas', component: () => import('./views/PrivateCA.vue'), meta: { titleKey: 'nav.privateCA', subtitleKey: 'privateCA.subtitle' } },
      { path: 'deploy', component: () => import('./views/Credentials.vue'), meta: { titleKey: 'nav.deploy', subtitleKey: 'credentials.deploySubtitle', tab: 'deploy' } },
      { path: 'plugins', component: () => import('./views/Plugins.vue'), meta: { titleKey: 'nav.dnsPlugins', subtitleKey: 'plugins.subtitle' } },
      { path: 'notifications', component: () => import('./views/Notifications.vue'), meta: { titleKey: 'nav.notifications', subtitleKey: 'notifications.subtitle' } },
      { path: 'database', component: () => import('./views/Database.vue'), meta: { titleKey: 'nav.database', subtitleKey: 'database.subtitle' } },
      { path: 'logs', component: () => import('./views/Logs.vue'), meta: { titleKey: 'nav.logs', subtitleKey: 'logs.subtitle' } },
      // 兼容旧地址：直接打开统一日志页的系统日志页签。
      { path: 'system-logs', component: () => import('./views/Logs.vue'), meta: { titleKey: 'nav.logs', subtitleKey: 'logs.subtitle', logTab: 'system' } },
      { path: 'sessions', component: () => import('./views/Sessions.vue'), meta: { titleKey: 'nav.sessions', subtitleKey: 'sessions.subtitle' } },
      {
        path: 'settings',
        component: () => import('./views/settings/SettingsLayout.vue'),
        meta: { titleKey: 'nav.settings' },
        // 兼容旧的 /settings#settings-xxx 锚点链接，直接跳到对应子页面。
        redirect: (to) => {
          const sectionRoutes: Record<string, string> = {
            'settings-account': 'account',
            'settings-crypto': 'crypto',
            'settings-session': 'session',
            'settings-client-ip': 'client-ip',
            'settings-entry': 'entry',
            'settings-site': 'site',
            'settings-security-alerts': 'security-alerts',
            'settings-panel-tls': 'panel-tls',
            'settings-trust': 'trust',
            'settings-runtime': 'runtime',
            'settings-backup': 'backup',
            'settings-about': 'about'
          }
          const hash = to.hash.replace(/^#/, '')
          // 用对象形式重定向，丢弃旧锚点 hash，避免地址栏残留 #settings-xxx。
          return { path: `/settings/${sectionRoutes[hash] || 'account'}`, hash: '' }
        },
        children: [
          { path: 'account', component: () => import('./views/settings/AccountPage.vue'), meta: { titleKey: 'settings.loginAccount' } },
          { path: 'crypto', component: () => import('./views/settings/CryptoPage.vue'), meta: { titleKey: 'settings.cryptoTitle' } },
          { path: 'session', component: () => import('./views/settings/SessionPage.vue'), meta: { titleKey: 'settings.sessionSecurityTitle' } },
          { path: 'client-ip', component: () => import('./views/settings/ClientIPPage.vue'), meta: { titleKey: 'settings.clientIPTitle' } },
          { path: 'entry', component: () => import('./views/settings/EntryPage.vue'), meta: { titleKey: 'settings.entryTitle' } },
          { path: 'site', component: () => import('./views/settings/SitePage.vue'), meta: { titleKey: 'settings.siteTitle' } },
          { path: 'security-alerts', component: () => import('./views/settings/SecurityAlertsPage.vue'), meta: { titleKey: 'notifications.securityTitle' } },
          { path: 'panel-tls', component: () => import('./views/settings/PanelTLSPage.vue'), meta: { titleKey: 'settings.panelTLSTitle' } },
          { path: 'trust', component: () => import('./views/settings/TrustPage.vue'), meta: { titleKey: 'settings.tabTrust' } },
          { path: 'runtime', component: () => import('./views/settings/RuntimeConfigPage.vue'), meta: { titleKey: 'settings.runtimeConfigTitle' } },
          { path: 'backup', component: () => import('./views/settings/BackupPage.vue'), meta: { titleKey: 'settings.tabBackup' } },
          { path: 'about', component: () => import('./views/settings/AboutPage.vue'), meta: { titleKey: 'settings.tabAbout' } }
        ]
      },
      // 未匹配的地址保留控制台框架，展示 404 页面而不是静默跳回仪表盘。
      { path: ':pathMatch(.*)*', component: NotFound, meta: { titleKey: 'notFound.title' } }
    ]
  }
]

const router = createRouter({
  history: createWebHistory(),
  routes,
  // 切页回到顶部；浏览器前进/后退时恢复原来的滚动位置。
  scrollBehavior(_to, _from, savedPosition) {
    return savedPosition ?? { top: 0 }
  }
})

// 首次进入由 index.html 的首屏启动层负责，后续切换页面使用顶部进度条。
let initialNavigation = true

router.beforeEach(async (to, from) => {
  const isInitial = initialNavigation
  initialNavigation = false
  // 公开页（登录、安装）与公开页之间的切换已有按钮级反馈，
  // 不再叠加顶部进度条，避免登录成功后出现多余的等待动画。
  if (!isInitial && !from.meta.public && !to.meta.public) beginRouteLoading()

  document.title = to.meta.titleKey ? `${t(to.meta.titleKey)} · LACTSSL-Lite` : 'LACTSSL-Lite'

  if (to.meta.public) {
    return true
  }

  // 新流程：先确认登录态，再检查数据库加密是否已解锁。
  // 未登录时先回登录页；锁定态登录页仍可正常使用。
  if (!state.user) {
    try {
      await loadUser()
    } catch (_) {
      if (!isInitial) endRouteLoading()
      return { path: loginPath }
    }
  }

  // 已登录但数据库锁定：进入解锁页，解锁后再回原地址。
  try {
    const crypto = await loadCryptoStatus()
    if (crypto.initialized && !crypto.unlocked) {
      if (!isInitial) endRouteLoading()
      return unlockLocation(to.fullPath)
    }
  } catch (_) {
    // 后端尚未提供加密接口时按“未启用”处理，不阻塞原有导航。
  }

  // 登录后先应用服务端保存的语言，再渲染页面，避免动态元数据使用旧语言。
  if (!state.settings) {
    try {
      const settings = await loadSettings()
      if (settings.language) setLocale(settings.language)
    } catch (_) {
      // 保持本地语言
    }
  }
  return true
})

// 升级后二进制里的旧 chunk 已被替换，仍持有旧 index 的页面动态 import 会 404。
// 此时刷新一次页面拿新的入口文件，避免停在无法继续导航的旧版本。
const CHUNK_RELOAD_KEY = 'lactssl:chunk-reload'

// 导航成功、被取消或失败都会触发 afterEach，确保进度条不会残留。
router.afterEach((_to, _from, failure) => {
  // 只有导航成功才清除升级刷新标记；失败时保留标记，避免刷新循环。
  if (!failure) {
    try {
      sessionStorage.removeItem(CHUNK_RELOAD_KEY)
    } catch (_) {
      // 隐私模式下 sessionStorage 不可用，忽略即可。
    }
  }
  endRouteLoading()
})

router.onError((error) => {
  endRouteLoading()
  const message = error instanceof Error ? error.message : String(error)
  if (!/dynamically imported module|Importing a module script failed|ChunkLoadError/i.test(message)) {
    return
  }
  // 每个会话只自动刷新一次；导航成功后由 afterEach 清除标记，避免刷新循环。
  try {
    if (sessionStorage.getItem(CHUNK_RELOAD_KEY)) return
    sessionStorage.setItem(CHUNK_RELOAD_KEY, '1')
  } catch (_) {
    return
  }
  window.location.reload()
})

export default router
