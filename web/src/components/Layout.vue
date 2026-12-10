<template>
  <div class="shell">
    <aside class="sidebar" :class="{ open: mobileOpen }">
      <div class="sidebar-brand">
        <img src="/logo.svg" alt="LACTSSL-Lite" />
        <div>
          <div class="brand-name">LACTSSL-Lite</div>
          <div class="brand-sub">{{ t('app.brandSub') }}</div>
        </div>
      </div>

      <nav class="sidebar-nav">
        <template v-for="group in menus" :key="group.label">
          <div v-if="group.label" class="nav-group">{{ t(group.label) }}</div>
          <div
            v-for="item in group.items"
            :key="item.path"
            class="nav-item"
            :class="{ active: isActive(item.path) }"
            @click="go(item.path)"
          >
            <el-icon><component :is="item.icon" /></el-icon>
            <span>{{ t(item.label) }}</span>
          </div>
        </template>
      </nav>
    </aside>

    <div class="overlay" :class="{ show: mobileOpen }" @click="mobileOpen = false"></div>

    <div class="main-wrap">
      <header class="topbar">
        <div class="topbar-left">
          <el-button class="mobile-toggle" text circle @click="mobileOpen = !mobileOpen">
            <el-icon size="20"><Menu /></el-icon>
          </el-button>
          <div class="crumb">
            {{ t('nav.console') }} <span style="margin: 0 6px; color: #cbd5e1">/</span>
            <strong>{{ route.meta.titleKey ? t(route.meta.titleKey) : t('nav.dashboard') }}</strong>
          </div>
        </div>
        <div class="topbar-right">
          <el-dropdown trigger="click" @command="changeLocale">
            <el-button text size="small">
              <el-icon style="margin-right: 4px"><Connection /></el-icon>{{ currentLanguageLabel }}
            </el-button>
            <template #dropdown>
              <el-dropdown-menu>
                <el-dropdown-item v-for="locale in locales" :key="locale" :command="locale" :disabled="locale === activeLocale">
                  {{ localeMeta[locale]?.label || locale }}
                </el-dropdown-item>
              </el-dropdown-menu>
            </template>
          </el-dropdown>
          <span
            v-if="cryptoLocked"
            class="tag-soft tag-amber crypto-locked-tag"
            role="button"
            tabindex="0"
            @click="goUnlock"
            @keyup.enter="goUnlock"
          >
            <span class="list-dot" style="background: #f59e0b; width: 6px; height: 6px"></span>
            {{ t('nav.databaseLocked') }}
          </span>
          <span v-else class="tag-soft tag-green">
            <span class="list-dot" style="background: #10b981; width: 6px; height: 6px"></span>
            {{ t('nav.serviceRunning') }}
          </span>
          <el-tooltip :content="t('nav.refresh')" placement="bottom">
            <el-button text circle @click="refresh">
              <el-icon size="17"><Refresh /></el-icon>
            </el-button>
          </el-tooltip>
          <el-dropdown trigger="click" placement="bottom-end" @command="handleUserCommand">
            <div class="user-chip">
              <div class="avatar">{{ initial }}</div>
              <div class="user-meta">
                <div class="user-mail">{{ user?.email || t('nav.userNotLoggedIn') }}</div>
                <div class="user-role">{{ t('nav.admin') }} · {{ t('nav.personal') }}</div>
              </div>
              <el-icon style="color: #94a3b8"><ArrowDown /></el-icon>
            </div>
            <template #dropdown>
              <el-dropdown-menu>
                <el-dropdown-item command="settings">
                  <el-icon><Setting /></el-icon>{{ t('nav.settings') }}
                </el-dropdown-item>
                <el-dropdown-item command="logout" divided>
                  <el-icon><SwitchButton /></el-icon>{{ t('nav.logout') }}
                </el-dropdown-item>
              </el-dropdown-menu>
            </template>
          </el-dropdown>
        </div>
      </header>

      <main class="main-content">
        <el-alert
          v-if="cryptoLocked"
          :title="t('nav.databaseLocked')"
          type="error"
          :closable="false"
          show-icon
          style="margin-bottom: 16px"
        >
          <div class="muted" style="line-height: 1.8">{{ t('nav.databaseLockedDesc') }}</div>
          <el-button type="primary" plain style="margin-top: 10px" @click="goUnlock">{{ t('nav.unlockService') }}</el-button>
        </el-alert>
        <el-alert
          v-else-if="cryptoNotConfigured"
          :title="t('nav.encryptionNotConfigured')"
          type="warning"
          :closable="false"
          show-icon
          style="margin-bottom: 16px"
        >
          <div class="muted" style="line-height: 1.8">{{ t('nav.encryptionNotConfiguredDesc') }}</div>
          <el-button type="primary" plain style="margin-top: 10px" @click="goSettings">
            {{ t('nav.initializeEncryption') }}
          </el-button>
        </el-alert>
        <router-view v-slot="{ Component }">
          <!-- 嵌套路由（如 /settings/*）只按父级路径重建，避免切换子页时整页重挂载 -->
          <component :is="Component" :key="route.matched.length > 2 ? route.matched[1]?.path : route.fullPath" />
        </router-view>
      </main>
    </div>
  </div>
</template>

<script setup lang="ts">
import { ArrowDown, Bell, Box, Coin, Connection, Document, Key, Lock, Menu, Monitor, Odometer, Promotion, Refresh, Setting, SwitchButton, Tickets, UploadFilled } from '@element-plus/icons-vue'
import { computed, onMounted, ref, watch, type Component } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api, loginPath, unlockLocation } from '../api'
import { state, logout, loadCryptoStatus } from '../store'
import { availableLocales, currentLocale, localeMeta, setLocale } from '../i18n'
import { prefetchConsoleAssets } from '../prefetch'
import DnsAccountIcon from './DnsAccountIcon.vue'
import CAConfigIcon from './CAConfigIcon.vue'

interface MenuItem {
  path: string
  label: string
  icon: string | Component
}

interface MenuGroup {
  label: string
  items: MenuItem[]
}

const route = useRoute()
const router = useRouter()
const { t, locale } = useI18n()
const mobileOpen = ref(false)

const user = computed(() => state.user)
const initial = computed(() => (state.user?.email || 'K').slice(0, 1).toUpperCase())
const activeLocale = computed(() => locale.value || currentLocale())
const locales = computed(() => availableLocales())
const currentLanguageLabel = computed(() => localeMeta[activeLocale.value]?.label || activeLocale.value)
const cryptoLocked = computed(() => state.crypto.initialized && !state.crypto.unlocked)
const cryptoNotConfigured = computed(() => state.crypto.loaded && !state.crypto.initialized)

onMounted(() => {
  // 路由守卫通常已加载状态；这里兜底，保证直接渲染 Layout 时标签状态准确。
  void loadCryptoStatus().catch(() => undefined)
  // 刷新页面或复用已有登录态进入控制台时也补齐预取；
  // 2 小时内已预取过则直接跳过。
  void prefetchConsoleAssets()
})

const menus: MenuGroup[] = [
  {
    label: '',
    items: [{ path: '/dashboard', label: 'nav.dashboard', icon: Odometer }]
  },
  {
    label: 'nav.groupCertificates',
    items: [
      { path: '/certificates', label: 'nav.certificates', icon: Document },
      { path: '/tasks', label: 'nav.tasks', icon: Promotion },
      { path: '/monitors', label: 'nav.monitors', icon: Monitor },
      { path: '/ca-configs', label: 'nav.caConfigs', icon: CAConfigIcon },
      { path: '/private-cas', label: 'nav.privateCA', icon: Lock },
    ]
  },
  {
    label: 'nav.groupCredentials',
    items: [
      { path: '/dns', label: 'nav.dns', icon: DnsAccountIcon },
      { path: '/deploy', label: 'nav.deploy', icon: UploadFilled }
    ]
  },
  {
    label: 'nav.groupPlugins',
    items: [
      { path: '/plugins', label: 'nav.dnsPlugins', icon: Box },
      { path: '/logs', label: 'nav.logs', icon: Tickets }
    ]
  },
  {
    label: 'nav.groupSystem',
    items: [
      { path: '/notifications', label: 'nav.notifications', icon: Bell },
      { path: '/database', label: 'nav.database', icon: Coin },
      { path: '/sessions', label: 'nav.sessions', icon: Key },
      { path: '/settings', label: 'nav.settings', icon: Setting }
    ]
  }
]

watch(
  () => route.fullPath,
  () => {
    mobileOpen.value = false
  }
)


function isActive(path: string): boolean {
  // 旧地址 /system-logs 复用统一日志页，仍高亮「日志」菜单。
  if (path === '/logs' && route.path === '/system-logs') return true
  // 设置等父级菜单在子路由（/settings/account 等）下仍保持高亮。
  return route.path === path || route.path.startsWith(path + '/')
}

function go(path: string): void {
  if (route.path !== path) router.push(path)
}

function goUnlock(): void {
  router.push(unlockLocation(route.fullPath))
}

function goSettings(): void {
  // 「初始化加密」引导直接进入数据库加密页。
  router.push('/settings/crypto')
}

function refresh(): void {
  window.location.reload()
}

async function changeLocale(value: string): Promise<void> {
  setLocale(value)
  try {
    await api.put('/settings', { language: value })
  } catch (_) {
    // 语言已本地生效，保存失败不影响使用
  }
  // 重新加载页面，让后端返回的元数据、日志与状态全部切换到新语言。
  window.location.reload()
}

async function handleUserCommand(command: string): Promise<void> {
  if (command === 'settings') {
    router.push('/settings')
    return
  }
  if (command === 'logout') {
    try {
      await ElMessageBox.confirm(t('nav.logoutConfirm'), t('nav.logoutTitle'), {
        confirmButtonText: t('nav.exit'),
        cancelButtonText: t('common.cancel'),
        type: 'warning'
      })
      // 必须等服务端确认清除会话后再跳转，否则会造成“假登出”。
      try {
        await api.post('/auth/logout')
      } catch (_) {
        ElMessage.error(t('nav.logoutFailed'))
        return
      }
      logout()
      router.push(loginPath)
    } catch (_) {
      // 用户取消
    }
  }
}
</script>

<style scoped>
.crypto-locked-tag {
  cursor: pointer;
  user-select: none;
}

.crypto-locked-tag:focus-visible {
  outline: 2px solid #f59e0b;
  outline-offset: 2px;
}
</style>
