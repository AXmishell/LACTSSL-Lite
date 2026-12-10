<template>
  <div class="auth-shell auth-shell-single">
    <section class="auth-panel">
      <div class="auth-form">
        <div class="mobile-logo">
          <img src="/logo.svg" alt="LACTSSL-Lite" />
          <span>LACTSSL-Lite</span>
        </div>
        <h2>{{ t('auth.welcome') }}</h2>
        <div class="sub">{{ t('auth.subtitle') }}</div>

        <el-alert
          v-if="needsSetup"
          :title="t('auth.notInitializedTitle')"
          type="info"
          :closable="false"
          show-icon
          style="margin-bottom: 16px"
        >
          <div class="muted" style="line-height: 1.8">{{ t('auth.notInitializedDesc') }}</div>
          <el-button type="primary" style="margin-top: 12px" @click="goInstall">{{ t('auth.goInstall') }}</el-button>
        </el-alert>

        <el-alert
          v-if="sessionNotice && !needsSetup"
          :title="sessionNotice"
          type="warning"
          closable
          show-icon
          style="margin-bottom: 16px"
          @close="sessionNotice = ''"
        />

        <el-alert
          v-if="lockedNotice && !needsSetup"
          :title="t('auth.lockedTitle')"
          type="warning"
          :closable="false"
          show-icon
          style="margin-bottom: 16px"
        >
          <div class="muted" style="line-height: 1.8">{{ t('auth.lockedDesc') }}</div>
        </el-alert>

        <div v-if="!needsSetup && cryptoChecked && passkeyVisible" class="auth-tabs" role="tablist">
          <button
            type="button"
            class="auth-tab"
            :class="{ active: loginMode === 'password' }"
            role="tab"
            :aria-selected="loginMode === 'password'"
            @click="switchLoginMode('password')"
          >
            {{ t('auth.passwordLoginTab') }}
          </button>
          <button
            type="button"
            class="auth-tab"
            :class="{ active: loginMode === 'passkey' }"
            role="tab"
            :aria-selected="loginMode === 'passkey'"
            @click="switchLoginMode('passkey')"
          >
            {{ t('auth.passkeyLoginTab') }}
          </button>
        </div>

        <el-alert
          v-if="errorMessage && !needsSetup"
          :title="errorMessage"
          :type="totpNotice ? 'success' : 'error'"
          :closable="false"
          :show-icon="!totpNotice"
          style="margin-bottom: 16px"
        />

        <el-form
          v-if="!needsSetup && cryptoChecked && loginMode === 'password'"
          :model="form"
          label-position="top"
          @submit.prevent="submit"
        >
          <el-form-item :label="t('auth.email')">
            <el-input v-model="form.email" size="large" placeholder="name@example.com" autocomplete="username">
              <template #prefix><el-icon><Message /></el-icon></template>
            </el-input>
          </el-form-item>
          <el-form-item :label="t('auth.password')">
            <el-input
              v-model="form.password"
              size="large"
              type="password"
              show-password
              :placeholder="t('auth.passwordPlaceholder')"
              autocomplete="current-password"
              @keyup.enter="submit"
            >
              <template #prefix><el-icon><Lock /></el-icon></template>
            </el-input>
          </el-form-item>
          <el-form-item v-if="totpRequired" :label="t('auth.totp')">
            <el-input
              ref="totpInput"
              v-model="form.totp"
              size="large"
              maxlength="6"
              :placeholder="t('auth.totpPlaceholder')"
              autocomplete="one-time-code"
              @keyup.enter="submit"
            >
              <template #prefix><el-icon><Key /></el-icon></template>
            </el-input>
          </el-form-item>

          <el-button type="primary" size="large" style="width: 100%" :loading="loading" @click="submit">
            {{ totpRequired ? t('auth.verifyLogin') : t('auth.login') }}
          </el-button>
        </el-form>

        <div v-else-if="!needsSetup && cryptoChecked && loginMode === 'passkey'" class="passkey-login">
          <div class="passkey-card">
            <div class="passkey-icon"><el-icon :size="24"><Key /></el-icon></div>
            <div class="form-help">{{ passkeyUsable ? t('auth.passkeyLoginHint') : t('settings.passkeyUnavailable') }}</div>
            <el-button
              type="primary"
              size="large"
              class="passkey-submit"
              :loading="passkeyLoading"
              :disabled="!passkeyUsable"
              @click="submitPasskey"
            >
              {{ t('auth.passkeyLogin') }}
            </el-button>
          </div>
        </div>

        <div class="auth-hint">
          {{ t('auth.hint1') }}<br />
          {{ t('auth.hint2') }}<br />
          {{ t('auth.hint3') }}
        </div>
      </div>
    </section>
  </div>
</template>

<script setup lang="ts">
import { Key, Lock, Message } from '@element-plus/icons-vue'
import { onMounted, ref, nextTick, computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { api, installPath, sessionNoticeStorageKey, unlockLocation } from '../api'
import { state, loadUser, loadCryptoStatus } from '../store'
import { beginLoading, endLoading } from '../loading'
import { isPasskeyCancelled, loginWithPasskey, passkeySecureContext, passkeySupported } from '../passkeys'
import { prefetchConsoleAssets } from '../prefetch'
import { apiErrorMessage, isApiError } from '../utils'
import type { AuthResult, PasskeyAvailability, SetupStatus } from '../types'

// 登录成功后保留的过渡加载时长（含 200ms 淡出），只用于 /login → 控制台，
// 不影响后台页面切换。
const LOGIN_LOADING_MS = 900
const LOGIN_LOADING_FADE_MS = 200

const router = useRouter()
const route = useRoute()
const { t } = useI18n()
const loading = ref(false)
const passkeyLoading = ref(false)
const passkeyAvailable = computed(() => passkeySupported())
// 服务端确认是否已有通行密钥；未注册时不展示登录入口。
const passkeyConfigured = ref(false)
// 只有浏览器支持且服务端已有凭据时才展示密码 / 通行密钥切换页签。
const passkeyVisible = computed(() => passkeyAvailable.value && passkeyConfigured.value)
const passkeyUsable = computed(() => passkeySupported() && passkeySecureContext())
// 登录方式页签：默认密码登录，已配置通行密钥时可切换到通行密钥登录。
const loginMode = ref<'password' | 'passkey'>('password')
const totpRequired = ref(false)
const errorMessage = ref('')
// 两步验证提示使用绿色提示样式，其余错误仍使用红色错误样式。
const totpNotice = ref(false)
const needsSetup = ref(false)
const lockedNotice = ref(false)
// 被服务端强制退出时写入的提示，只在本次登录页展示一次。
const sessionNotice = ref('')
// 加密状态查询完成前不渲染登录表单，避免先闪出随后会被锁定提示替代的控件。
const cryptoChecked = ref(false)
const totpInput = ref<{ focus: () => void } | null>(null)

const form = ref({ email: '', password: '', totp: '' })

onMounted(async () => {
  // 服务端因 IP 变化、并发登录或被顶替而强制退出时，会把原因写入
  // sessionStorage；这里读取后立即清除，确保只提示一次。
  try {
    const notice = window.sessionStorage.getItem(sessionNoticeStorageKey)
    if (notice) {
      sessionNotice.value = notice
      window.sessionStorage.removeItem(sessionNoticeStorageKey)
    }
  } catch (_) {
    sessionNotice.value = ''
  }
  // 会话在 HttpOnly Cookie 中，直接向服务端确认是否已登录。
  try {
    await loadUser(true)
    const target = await postLoginTarget()
    router.replace(target)
    return
  } catch (_) {
    // 未登录，继续显示登录表单
  }
  // 单独查询通行密钥是否已注册：没有凭据时隐藏入口，避免用户点击后必然失败。
  void loadPasskeyAvailability()
  try {
    const status = await api.get<SetupStatus>('/setup/status')
    if (status.initialized === false) {
      // 不做自动跳转：在登录页给出明确提示和按钮，由用户决定何时进入初始化。
      needsSetup.value = true
    } else if (typeof status.initialized !== 'boolean') {
      showError(t('auth.cannotGetStatus'))
    }
  } catch (error: unknown) {
    showError(apiErrorMessage(error, t('auth.cannotGetStatus')))
  }
  // 加密锁定不影响登录页本身，但需要在表单上方给出解锁入口。
  try {
    const crypto = await loadCryptoStatus(true)
    lockedNotice.value = crypto.initialized && !crypto.unlocked
  } catch (_) {
    lockedNotice.value = false
  } finally {
    cryptoChecked.value = true
  }
})

function goInstall(): void {
  router.push(installPath)
}

// 普通错误提示：红色错误样式。
function showError(message: string): void {
  totpNotice.value = false
  errorMessage.value = message
}

// 两步验证提示：绿色提示样式，不带图标。
function showTotpNotice(message: string): void {
  totpNotice.value = true
  errorMessage.value = message
}

function clearError(): void {
  totpNotice.value = false
  errorMessage.value = ''
}

// switchLoginMode 在密码登录与通行密钥登录之间切换，切换时清掉上一页签的错误提示。
function switchLoginMode(mode: 'password' | 'passkey'): void {
  if (loginMode.value === mode) return
  loginMode.value = mode
  clearError()
}

async function submit(): Promise<void> {
  if (!form.value.email || !form.value.password) {
    showError(t('auth.fillEmailPassword'))
    return
  }
  if (totpRequired.value && !form.value.totp) {
    showError(t('auth.enterTotp'))
    return
  }
  loading.value = true
  clearError()
  try {
    const data = await api.post<AuthResult>('/auth/login', {
      email: form.value.email.trim(),
      password: form.value.password,
      totp: form.value.totp
    })
    await finishLogin(data)
    ElMessage.success(t('auth.loginSuccess'))
  } catch (error: unknown) {
    if (isApiError(error) && (error.locked || error.unlockRequired)) {
      // 加载阶段可能还没发现锁定，提交时才拿到 423：直接引导去解锁。
      await router.replace(unlockTarget())
      return
    }
    if (isApiError(error) && error.totpRequired) {
      totpRequired.value = true
      showTotpNotice(t('auth.totpRequiredNotice'))
      await nextTick()
      totpInput.value?.focus()
    } else {
      showError(apiErrorMessage(error))
    }
  } finally {
    loading.value = false
  }
}

// 服务端确认是否已注册通行密钥：没有凭据时隐藏入口，避免展示注定失败的按钮。
async function loadPasskeyAvailability(): Promise<void> {
  if (!passkeyAvailable.value) return
  try {
    const data = await api.get<PasskeyAvailability>('/auth/passkey/available')
    passkeyConfigured.value = data?.available === true
  } catch (error) {
    // 查询失败时按未注册处理，不让用户面对不可用的登录入口。
    passkeyConfigured.value = false
    console.warn('failed to load passkey availability', error)
  }
}

async function submitPasskey(): Promise<void> {
  if (passkeyLoading.value) return
  if (!passkeyUsable.value) {
    showError(t('settings.passkeyUnavailable'))
    return
  }
  passkeyLoading.value = true
  clearError()
  try {
    const data = await loginWithPasskey()
    await finishLogin(data)
    ElMessage.success(t('auth.loginSuccess'))
  } catch (error: unknown) {
    if (isApiError(error) && (error.locked || error.unlockRequired)) {
      // 与密码登录一致：锁定期间直接去解锁，不展示无意义的登录错误。
      await router.replace(unlockTarget())
      return
    }
    if (isPasskeyCancelled(error)) {
      showError(t('settings.passkeyCancelled'))
    } else if (isApiError(error) && (error.status === 401 || error.status === 400)) {
      showError(apiErrorMessage(error, t('auth.passkeyLoginFailed')))
    } else {
      showError(apiErrorMessage(error, t('auth.passkeyLoginFailed')))
    }
  } finally {
    passkeyLoading.value = false
  }
}

// finishLogin 统一处理密码登录与通行密钥登录成功后的跳转与加载层。
async function finishLogin(data: AuthResult): Promise<void> {
  state.user = data.user
  state.settings = null
  state.meta = null
  // 登录成功使用全局默认加载层（同样的延迟显示、文案与动画），
  // 仅把展示时长保留为约 900ms；控制台内部切换不套用该时长。
  const startedAt = performance.now()
  beginLoading()
  // 登录成功后立即在后台一次性预取控制台前端资源；不阻塞页面跳转，
  // 后续路由切换直接命中浏览器模块缓存。
  void prefetchConsoleAssets()
  try {
    let target: { path: string; query?: Record<string, string> }
    if (data.locked || data.unlock_required) {
      // 登录成功但数据库仍锁定：先进入解锁页。
      lockedNotice.value = true
      target = unlockTarget()
    } else {
      target = await postLoginTarget()
    }
    await router.replace(target)
    const remaining = LOGIN_LOADING_MS - LOGIN_LOADING_FADE_MS - (performance.now() - startedAt)
    if (remaining > 0) await new Promise((resolve) => window.setTimeout(resolve, remaining))
  } finally {
    endLoading()
  }
}

// postLoginTarget 在登录成功后读取加密状态；锁定则先解锁，而不是进入控制台。
async function postLoginTarget(): Promise<{ path: string; query?: Record<string, string> }> {
  try {
    const crypto = await loadCryptoStatus(true)
    lockedNotice.value = crypto.initialized && !crypto.unlocked
    if (lockedNotice.value) {
      return unlockTarget()
    }
  } catch (_) {
    // 旧后端没有加密接口时按未启用处理。
  }
  return { path: '/dashboard' }
}

// 只接受站内绝对路径，避免 redirect 参数被用于开放重定向。
function redirectTarget(): string {
  const raw = route.query.redirect
  const value = Array.isArray(raw) ? raw[0] : raw
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//')) return '/dashboard'
  return value
}

// 解锁入口带上当前 redirect，解锁后可回到用户原本要去的页面；
// 目标是默认的仪表盘时不带查询参数。
function unlockTarget(): { path: string; query?: Record<string, string> } {
  return unlockLocation(redirectTarget())
}
</script>
