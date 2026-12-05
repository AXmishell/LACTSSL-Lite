<template>
  <div class="auth-shell auth-shell-single">
    <section class="auth-panel">
      <div class="auth-form" v-loading="statusLoading">
        <div class="mobile-logo">
          <img src="/logo.svg" alt="LACTSSL-Lite" />
          <span>LACTSSL-Lite</span>
        </div>
        <h2>{{ t('unlock.title') }}</h2>
        <div class="sub">{{ t('unlock.subtitle') }}</div>
        <div v-if="hasSession" class="form-help">{{ t('unlock.sessionHint') }}</div>

        <template v-if="notInitialized">
          <el-alert :title="t('unlock.notInitializedTitle')" type="info" :closable="false" show-icon>
            <div class="muted" style="line-height: 1.8">{{ t('unlock.notInitializedDesc') }}</div>
            <el-button type="primary" style="margin-top: 12px" @click="backToEntry">{{ entryLabel }}</el-button>
          </el-alert>
        </template>

        <template v-else>
          <el-form :model="form" label-position="top" @submit.prevent="submit">
            <el-form-item :label="t('unlock.passphrase')">
              <el-input
                v-model="form.passphrase"
                size="large"
                type="password"
                show-password
                autocomplete="current-password"
                :placeholder="t('unlock.passphrasePlaceholder')"
                @keyup.enter="submit"
              >
                <template #prefix><el-icon><Lock /></el-icon></template>
              </el-input>
              <div class="form-help">{{ t('unlock.passphraseHint') }}</div>
            </el-form-item>

            <el-alert
              v-if="errorMessage"
              :title="errorMessage"
              type="error"
              :closable="false"
              show-icon
              style="margin-bottom: 16px"
            />

            <el-button type="primary" size="large" style="width: 100%" :loading="loading" @click="submit">
              {{ t('unlock.unlock') }}
            </el-button>
          </el-form>

          <div class="unlock-links">
            <el-button text type="primary" @click="goRecover">{{ t('unlock.useRecovery') }}</el-button>
            <el-button v-if="hasSession" text :loading="logoutLoading" @click="logoutToLogin">{{ t('nav.logout') }}</el-button>
          </div>
        </template>
      </div>
    </section>
  </div>
</template>

<script setup lang="ts">
import { Lock } from '@element-plus/icons-vue'
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { api, errorText, installPath, loginPath } from '../api'
import { loadCryptoStatus, loadUser, logout as clearSession } from '../store'
import type { SetupStatus } from '../types'

const route = useRoute()
const router = useRouter()
const { t } = useI18n()

const form = ref({ passphrase: '' })
const loading = ref(false)
const statusLoading = ref(true)
const notInitialized = ref(false)
const errorMessage = ref('')
// 锁定期间仍可能存在有效登录会话，此时解锁后可直接回到原页面。
const hasSession = ref(false)
const logoutLoading = ref(false)
// 加密未初始化时，根据系统是否已完成安装决定回到登录页还是安装页。
const systemInitialized = ref(true)
const entryLabel = computed(() => (systemInitialized.value ? t('unlock.backToLogin') : t('unlock.goInstall')))

// 只接受站内绝对路径，避免 redirect 参数被用于开放重定向。
function redirectTarget(): string {
  const raw = route.query.redirect
  const value = Array.isArray(raw) ? raw[0] : raw
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//')) return '/dashboard'
  return value
}

onMounted(async () => {
  try {
    // 新流程要求先登录再解锁：没有有效会话时直接回登录页。
    try {
      await loadUser(true)
      hasSession.value = true
    } catch (_) {
      hasSession.value = false
    }
    if (!hasSession.value) {
      await router.replace(loginPath)
      return
    }
    const crypto = await loadCryptoStatus(true)
    if (!crypto.initialized) {
      notInitialized.value = true
      try {
        const setup = await api.get<SetupStatus>('/setup/status')
        systemInitialized.value = setup.initialized !== false
      } catch (_) {
        systemInitialized.value = true
      }
      return
    }
    if (crypto.unlocked) {
      // 已经解锁时允许直接回到原页面或登录页，避免停留在无意义的页面。
      await afterUnlock(true)
    }
  } catch (error) {
    errorMessage.value = errorText(error) || t('unlock.statusError')
  } finally {
    statusLoading.value = false
  }
})

async function submit(): Promise<void> {
  if (loading.value) return
  if (!form.value.passphrase) {
    errorMessage.value = t('unlock.passphraseRequired')
    return
  }
  loading.value = true
  errorMessage.value = ''
  try {
    // 口令只用于本次请求，不写入存储或日志。
    await api.post('/crypto/unlock', { passphrase: form.value.passphrase })
    form.value.passphrase = ''
    await loadCryptoStatus(true)
    ElMessage.success(t('unlock.success'))
    await afterUnlock(true)
  } catch (error) {
    errorMessage.value = errorText(error)
  } finally {
    loading.value = false
  }
}

// afterUnlock 在解锁后确认会话；没有有效会话时回到登录页。
async function afterUnlock(useRedirect: boolean): Promise<void> {
  try {
    await loadUser(true)
    await router.replace(useRedirect ? redirectTarget() : '/dashboard')
  } catch (_) {
    await router.replace(loginPath)
  }
}

function goRecover(): void {
  router.push('/recover')
}

function backToEntry(): void {
  router.replace(systemInitialized.value ? loginPath : installPath)
}

// logoutToLogin 清理服务端会话后再回登录页；失败时留在当前页，
// 避免 Cookie 未清导致登录页又被会话跳回解锁页。
async function logoutToLogin(): Promise<void> {
  if (logoutLoading.value) return
  logoutLoading.value = true
  errorMessage.value = ''
  try {
    await api.post('/auth/logout')
    clearSession()
    await router.replace(loginPath)
  } catch (error) {
    errorMessage.value = errorText(error) || t('nav.logoutFailed')
  } finally {
    logoutLoading.value = false
  }
}
</script>

<style scoped>
.unlock-links {
  display: flex;
  justify-content: space-between;
  gap: 12px;
  margin-top: 14px;
  flex-wrap: wrap;
}
</style>
