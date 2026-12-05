<template>
  <div class="auth-shell auth-shell-single">
    <section class="auth-panel">
      <div class="auth-form auth-form-wide">
        <div class="mobile-logo">
          <img src="/logo.svg" alt="LACTSSL-Lite" />
          <span>LACTSSL-Lite</span>
        </div>

        <template v-if="!newRecoveryKey">
          <h2>{{ t('recover.title') }}</h2>
          <div class="sub">{{ t('recover.subtitle') }}</div>

          <el-form :model="form" label-position="top" @submit.prevent="submit">
            <el-form-item :label="t('recover.recoveryKey')">
              <el-input
                v-model="form.recoveryKey"
                type="textarea"
                :rows="3"
                :placeholder="t('recover.recoveryKeyPlaceholder')"
                autocomplete="off"
                spellcheck="false"
                class="recovery-key-input"
              />
            </el-form-item>
            <el-form-item :label="t('recover.newPassphrase')">
              <el-input
                v-model="form.newPassphrase"
                size="large"
                type="password"
                show-password
                autocomplete="new-password"
                :placeholder="t('recover.newPassphrasePlaceholder')"
              >
                <template #prefix><el-icon><Lock /></el-icon></template>
              </el-input>
            </el-form-item>
            <el-form-item :label="t('recover.confirmPassphrase')">
              <el-input
                v-model="form.confirmPassphrase"
                size="large"
                type="password"
                show-password
                autocomplete="new-password"
                :placeholder="t('recover.confirmPlaceholder')"
                @keyup.enter="submit"
              >
                <template #prefix><el-icon><Lock /></el-icon></template>
              </el-input>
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
              {{ t('recover.submit') }}
            </el-button>
          </el-form>

          <div class="auth-hint">
            <el-button text type="primary" style="padding: 0" @click="backToLogin">{{ t('recover.backToLogin') }}</el-button>
          </div>
        </template>

        <template v-else>
          <h2>{{ t('recover.successTitle') }}</h2>
          <div class="sub">{{ t('recover.successDesc') }}</div>

          <el-alert
            :title="t('recover.shownOnce')"
            type="warning"
            :closable="false"
            show-icon
            style="margin-bottom: 16px"
          />

          <div class="recovery-key-box">
            <div class="muted" style="margin-bottom: 6px">{{ t('recover.newRecoveryKey') }}</div>
            <div class="mono break-all">{{ newRecoveryKey }}</div>
          </div>

          <div class="flex gap-10 wrap" style="margin-top: 14px">
            <el-button :icon="Document" @click="copyKey">{{ t('recover.copy') }}</el-button>
            <el-button :icon="Download" @click="downloadKey">{{ t('recover.download') }}</el-button>
          </div>

          <el-checkbox v-model="saved" style="margin-top: 20px; display: block">
            {{ t('recover.savedConfirm') }}
          </el-checkbox>

          <el-button
            type="primary"
            size="large"
            style="width: 100%; margin-top: 12px"
            :disabled="!saved"
            @click="continueToLogin"
          >
            {{ t('recover.continue') }}
          </el-button>
        </template>
      </div>
    </section>
  </div>
</template>

<script setup lang="ts">
import { Document, Download, Lock } from '@element-plus/icons-vue'
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { api, copyText, errorText, loginPath } from '../api'
import { loadCryptoStatus, loadUser } from '../store'

interface RecoverResult {
  unlocked: boolean
  recovery_key: string
}

const router = useRouter()
const { t } = useI18n()

const form = ref({ recoveryKey: '', newPassphrase: '', confirmPassphrase: '' })
const loading = ref(false)
const errorMessage = ref('')
// 新恢复密钥仅保存在当前页面内存中，确认后立即清空。
const newRecoveryKey = ref('')
const saved = ref(false)

// 恢复接口要求先登录；无有效会话时回到登录页。
onMounted(async () => {
  try {
    await loadUser(true)
  } catch (_) {
    await router.replace(loginPath)
  }
})

async function submit(): Promise<void> {
  if (loading.value) return
  const key = form.value.recoveryKey.trim()
  if (!key) {
    errorMessage.value = t('recover.recoveryKeyRequired')
    return
  }
  if ((form.value.newPassphrase || '').length < 8) {
    errorMessage.value = t('recover.passphraseMin')
    return
  }
  if (form.value.newPassphrase !== form.value.confirmPassphrase) {
    errorMessage.value = t('recover.passphraseMismatch')
    return
  }
  loading.value = true
  errorMessage.value = ''
  try {
    const data = await api.post<RecoverResult>('/crypto/recover', {
      recovery_key: key,
      new_passphrase: form.value.newPassphrase
    })
    newRecoveryKey.value = data.recovery_key || ''
    saved.value = false
    // 输入过的旧密钥和新口令不再保留。
    form.value.recoveryKey = ''
    form.value.newPassphrase = ''
    form.value.confirmPassphrase = ''
    try {
      await loadCryptoStatus(true)
    } catch (_) {
      // 恢复已成功；状态刷新失败不阻塞展示新密钥。
    }
    ElMessage.success(t('recover.successTitle'))
  } catch (error) {
    errorMessage.value = errorText(error)
  } finally {
    loading.value = false
  }
}

async function copyKey(): Promise<void> {
  if (!newRecoveryKey.value) return
  if (await copyText(newRecoveryKey.value)) {
    ElMessage.success(t('recover.copied'))
  } else {
    ElMessage.error(t('common.copyFailed'))
  }
}

function downloadKey(): void {
  if (!newRecoveryKey.value) return
  const content = `${t('recover.newRecoveryKey')}\n\n${newRecoveryKey.value}\n\n${t('recover.shownOnce')}\n`
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = `lactssl-recovery-key-${new Date().toISOString().slice(0, 10)}.txt`
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
}

function continueToLogin(): void {
  if (!saved.value) return
  newRecoveryKey.value = ''
  // 恢复成功后数据库已解锁，且当前会话仍然有效，直接进入控制台。
  router.replace('/dashboard')
}

function backToLogin(): void {
  router.replace(loginPath)
}
</script>

<style scoped>
.auth-form-wide {
  max-width: 440px;
}

.recovery-key-input :deep(.el-textarea__inner) {
  font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace;
  font-size: 12px;
  line-height: 1.6;
}

.recovery-key-box {
  padding: 12px 14px;
  border: 1px solid #eef1f6;
  border-radius: 10px;
  background: #f8fafc;
  font-size: 13px;
  line-height: 1.7;
}
</style>
