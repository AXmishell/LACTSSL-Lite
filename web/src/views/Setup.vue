<template>
  <div class="auth-shell auth-shell-single install-shell">
    <section class="auth-panel install-panel">
      <div class="auth-form auth-form--install install-card">
        <div class="install-brand">
          <img src="/logo.svg" alt="" />
          <span>LACTSSL-Lite</span>
        </div>

        <header class="install-head">
          <h1>{{ t('setup.title') }}</h1>
          <p class="sub">{{ t('setup.installSubtitle') }}</p>
        </header>

        <div class="install-progress" aria-hidden="true">
          <span class="install-progress-item" :class="progressClass(1)"><b>1</b><em>{{ t('setup.setupToken') }}</em></span>
          <i class="install-progress-line"></i>
          <span class="install-progress-item" :class="progressClass(2)"><b>2</b><em>{{ t('setup.stepAccount') }}</em></span>
          <i class="install-progress-line"></i>
          <span class="install-progress-item" :class="progressClass(3)"><b>3</b><em>{{ t('setup.stepRecovery') }}</em></span>
        </div>

        <!-- 令牌是所有安装路径共用的门禁，独立成卡片，移动端吸顶。 -->
        <section class="install-token" :class="{ 'is-filled': tokenFilled, 'has-error': !!tokenError }">
          <div class="install-token-head">
            <label class="install-token-label" for="setup-token">{{ t('setup.setupToken') }}</label>
            <span v-if="tokenFilled" class="install-token-state">
              <el-icon><CircleCheck /></el-icon>{{ t('setup.tokenFilled') }}
            </span>
          </div>
          <el-input
            id="setup-token"
            ref="tokenInput"
            v-model="setupToken"
            size="large"
            autocomplete="off"
            :placeholder="t('setup.setupTokenPlaceholder')"
            @input="tokenError = ''"
            @keyup.enter="submit"
          >
            <template #prefix><el-icon><Key /></el-icon></template>
          </el-input>
          <div v-if="tokenError" class="form-error" role="alert">{{ tokenError }}</div>
          <div v-else class="form-help">{{ t('setup.setupTokenHint') }}</div>
        </section>

        <el-form
          :model="form"
          label-position="top"
          class="install-fields"
          @submit.prevent="submit"
          @keyup.enter="submit"
        >
          <section class="install-group">
            <div class="install-group-head"><h2>{{ t('setup.credentialsGroup') }}</h2></div>
            <el-form-item :label="t('setup.email')">
              <el-input
                v-model="form.email"
                size="large"
                type="text"
                inputmode="email"
                placeholder="name@example.com"
                autocomplete="username"
                @input="clearError('email')"
              >
                <template #prefix><el-icon><Message /></el-icon></template>
              </el-input>
              <div v-if="fieldErrors.email" class="form-error" role="alert">{{ fieldErrors.email }}</div>
            </el-form-item>
            <el-form-item :label="t('setup.password')">
              <el-input
                v-model="form.password"
                size="large"
                type="password"
                show-password
                autocomplete="new-password"
                :placeholder="t('setup.passwordPlaceholder')"
                @input="clearError('password')"
              >
                <template #prefix><el-icon><Lock /></el-icon></template>
              </el-input>
              <div v-if="fieldErrors.password" class="form-error" role="alert">{{ fieldErrors.password }}</div>
            </el-form-item>
            <el-form-item :label="t('setup.confirm')">
              <el-input
                v-model="form.confirm"
                size="large"
                type="password"
                show-password
                autocomplete="new-password"
                :placeholder="t('setup.confirmPlaceholder')"
                @input="clearError('confirm')"
              >
                <template #prefix><el-icon><Lock /></el-icon></template>
              </el-input>
              <div v-if="fieldErrors.confirm" class="form-error" role="alert">{{ fieldErrors.confirm }}</div>
            </el-form-item>
          </section>

          <section class="install-group">
            <div class="install-group-head"><h2>{{ t('setup.encryptionGroup') }}</h2></div>
            <el-form-item :label="t('setup.encryptionPassphrase')">
              <el-input
                v-model="form.passphrase"
                size="large"
                type="password"
                show-password
                autocomplete="new-password"
                :placeholder="t('setup.encryptionPassphrasePlaceholder')"
                @input="clearError('passphrase')"
              >
                <template #prefix><el-icon><Key /></el-icon></template>
              </el-input>
              <div v-if="fieldErrors.passphrase" class="form-error" role="alert">{{ fieldErrors.passphrase }}</div>
              <div class="form-help">{{ t('setup.encryptionPassphraseHint') }}</div>
            </el-form-item>
            <el-form-item :label="t('setup.encryptionPassphraseConfirm')">
              <el-input
                v-model="form.passphraseConfirm"
                size="large"
                type="password"
                show-password
                autocomplete="new-password"
                :placeholder="t('setup.encryptionPassphraseConfirmPlaceholder')"
                @input="clearError('passphraseConfirm')"
              >
                <template #prefix><el-icon><Key /></el-icon></template>
              </el-input>
              <div v-if="fieldErrors.passphraseConfirm" class="form-error" role="alert">{{ fieldErrors.passphraseConfirm }}</div>
            </el-form-item>
          </section>
        </el-form>

        <el-alert v-if="errorMessage" :title="errorMessage" type="error" :closable="false" show-icon class="install-error" />

        <div class="install-actions">
          <el-button type="primary" size="large" class="install-submit" :loading="loading" @click="submit">
            {{ t('setup.create') }}
          </el-button>
          <el-button link type="primary" class="install-restore-entry" @click="openRestore">
            {{ t('setup.restoreEntry') }}
          </el-button>
        </div>

        <div class="auth-hint">
          {{ t('setup.hint1') }}<br />
          {{ t('setup.hint2') }}
        </div>
      </div>
    </section>

    <!-- 备份恢复是次要路径，收进弹窗，避免主流程出现两种并列模式。 -->
    <el-dialog
      v-model="restoreVisible"
      :title="t('setup.restoreTab')"
      width="560px"
      :close-on-click-modal="!restoring"
      :close-on-press-escape="!restoring"
      :show-close="!restoring"
    >
      <p class="install-dialog-sub">{{ t('setup.restoreBackupHint') }}</p>
      <el-form label-position="top" @submit.prevent>
        <el-form-item v-if="!setupToken.trim()" :label="t('setup.setupToken')">
          <el-input
            v-model="setupToken"
            size="large"
            autocomplete="off"
            :placeholder="t('setup.setupTokenPlaceholder')"
          >
            <template #prefix><el-icon><Key /></el-icon></template>
          </el-input>
          <div class="form-help">{{ t('setup.setupTokenHint') }}</div>
        </el-form-item>
        <el-form-item :label="t('setup.backupFile')">
          <el-upload
            ref="restoreUpload"
            :auto-upload="false"
            :show-file-list="false"
            accept=".zip,.db"
            :on-change="onRestoreFileChange"
          >
            <el-button :icon="Upload">{{ t('setup.chooseBackup') }}</el-button>
          </el-upload>
          <div v-if="restoreFileName" class="install-file" aria-live="polite">
            <el-icon><Document /></el-icon>
            <span :title="restoreFileName">{{ restoreFileName }}</span>
          </div>
        </el-form-item>
        <el-form-item :label="t('setup.restorePasswordPlaceholder')">
          <el-input
            v-model="restorePassword"
            type="password"
            show-password
            autocomplete="off"
            :placeholder="t('setup.restorePasswordPlaceholder')"
          />
        </el-form-item>
      </el-form>

      <div class="install-risk">
        <div class="install-risk-title">
          <el-icon><WarningFilled /></el-icon>
          <span>{{ t('setup.backupRiskTitle') }}</span>
        </div>
        <ul>
          <li>{{ t('setup.backupRisk1') }}</li>
          <li>{{ t('setup.backupRisk2') }}</li>
          <li>{{ t('setup.backupRisk3') }}</li>
          <li>{{ t('setup.backupRisk4') }}</li>
        </ul>
      </div>

      <el-alert
        v-if="restoreError"
        :title="restoreError"
        type="error"
        :closable="false"
        show-icon
        class="install-risk-alert"
      />

      <template #footer>
        <el-button
          type="danger"
          size="large"
          class="install-restore-submit"
          :loading="restoring"
          :disabled="!restoreFile"
          @click="restoreBackup"
        >
          {{ t('setup.restoreBackup') }}
        </el-button>
      </template>
    </el-dialog>

    <!-- 初始化完成后一次性展示数据库加密恢复密钥。 -->
    <el-dialog
      v-model="recoveryVisible"
      :title="t('setup.recoveryKeyTitle')"
      width="520px"
      :close-on-click-modal="false"
      :close-on-press-escape="false"
      :show-close="false"
    >
      <el-alert
        :title="t('setup.recoveryKeyWarning')"
        type="warning"
        :closable="false"
        show-icon
        style="margin-bottom: 16px"
      />
      <p class="muted" style="margin-top: 0; line-height: 1.8">{{ t('setup.recoveryKeyDesc') }}</p>
      <div class="recovery-key-box">
        <div class="mono break-all">{{ recoveryKey }}</div>
      </div>
      <div class="flex gap-10 wrap" style="margin-top: 14px">
        <el-button :icon="Document" @click="copyRecoveryKey">{{ t('setup.recoveryKeyCopy') }}</el-button>
        <el-button :icon="Download" @click="downloadRecoveryKey">{{ t('setup.recoveryKeyDownload') }}</el-button>
      </div>
      <el-checkbox v-model="recoverySaved" style="margin-top: 18px; display: block">
        {{ t('setup.recoveryKeySaved') }}
      </el-checkbox>
      <template #footer>
        <el-button type="primary" :disabled="!recoverySaved" @click="finishRecovery">
          {{ t('setup.recoveryKeyContinue') }}
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import type { InputInstance, UploadFile, UploadInstance } from 'element-plus'
import { CircleCheck, Document, Download, Key, Lock, Message, Upload, WarningFilled } from '@element-plus/icons-vue'
import { api, copyText, loginPath } from '../api'
import { apiErrorMessage, isApiError } from '../utils'
import { state, loadCryptoStatus } from '../store'
import type {
  AuthResult,
  MessageResult,
  SetupStatus
} from '../types'

const router = useRouter()
const { t } = useI18n()
const loading = ref(false)
const errorMessage = ref('')
const setupToken = ref('')
const tokenInput = ref<InputInstance>()
const tokenError = ref('')
const tokenFilled = computed(() => !!setupToken.value.trim())
const form = ref({ email: '', password: '', confirm: '', passphrase: '', passphraseConfirm: '' })
const fieldErrors = reactive({
  email: '',
  password: '',
  confirm: '',
  passphrase: '',
  passphraseConfirm: ''
})
const recoveryKey = ref('')
const recoveryVisible = ref(false)
const recoverySaved = ref(false)
const restoreVisible = ref(false)
const restoreUpload = ref<UploadInstance>()
const restoreFile = ref<File | null>(null)
const restoreFileName = ref('')
const restorePassword = ref('')
const restoring = ref(false)
const restoreError = ref('')

const activeStep = computed(() => {
  if (recoveryVisible.value) return 3
  if (!tokenFilled.value) return 1
  const current = form.value
  if (!current.email.trim() || !current.password || !current.confirm || !current.passphrase || !current.passphraseConfirm) {
    return 2
  }
  return 3
})

function progressClass(step: number): Record<string, boolean> {
  return {
    'is-active': activeStep.value === step,
    'is-done': activeStep.value > step
  }
}

const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

function setupHeaders(): Record<string, string> {
  return { 'X-LACTSSL-Lite-SETUP-TOKEN': setupToken.value.trim() }
}

function clearError(key: keyof typeof fieldErrors): void {
  fieldErrors[key] = ''
}

function validateForm(): boolean {
  fieldErrors.email = ''
  fieldErrors.password = ''
  fieldErrors.confirm = ''
  fieldErrors.passphrase = ''
  fieldErrors.passphraseConfirm = ''

  const email = form.value.email.trim()
  if (!email) {
    fieldErrors.email = t('setup.emailRequired')
  } else if (!emailPattern.test(email)) {
    fieldErrors.email = t('setup.emailInvalid')
  }
  if ((form.value.password || '').length < 8) {
    fieldErrors.password = t('setup.passwordMin')
  }
  if (form.value.password !== form.value.confirm) {
    fieldErrors.confirm = t('setup.passwordMismatch')
  }
  if ((form.value.passphrase || '').length < 8) {
    fieldErrors.passphrase = t('setup.encryptionPassphraseMin')
  }
  if (form.value.passphrase !== form.value.passphraseConfirm) {
    fieldErrors.passphraseConfirm = t('setup.encryptionPassphraseMismatch')
  }
  return !Object.values(fieldErrors).some(Boolean)
}

function openRestore(): void {
  restoreError.value = ''
  restoreVisible.value = true
}

onMounted(async () => {
  window.addEventListener('beforeunload', handleBeforeUnload)
  try {
    const status = await api.get<SetupStatus>('/setup/status')
    if (status.initialized) {
      router.replace(loginPath)
      return
    }
  } catch (_) {
    // 忽略状态探测失败，继续显示安装表单
  }
})

onUnmounted(() => {
  window.removeEventListener('beforeunload', handleBeforeUnload)
})

function handleBeforeUnload(event: BeforeUnloadEvent): void {
  if (!recoveryVisible.value) return
  event.preventDefault()
  event.returnValue = ''
}

async function submit(): Promise<void> {
  if (loading.value) return
  tokenError.value = ''
  if (!setupToken.value.trim()) {
    tokenError.value = t('setup.setupTokenRequired')
    tokenInput.value?.focus()
    return
  }
  errorMessage.value = ''
  if (!validateForm()) return
  loading.value = true
  try {
    const data = await api.post<AuthResult>('/setup', {
      email: form.value.email.trim(),
      password: form.value.password,
      passphrase: form.value.passphrase
    }, setupHeaders())
    state.user = data.user
    ElMessage.success(t('setup.success'))
    // 初始化完成后同步加密状态，避免进入控制台时被路由守卫误判为锁定。
    try {
      await loadCryptoStatus(true)
    } catch (_) {
      // 状态读取失败不阻塞初始化流程。
    }
    // 恢复密钥只展示一次；存在时先停留在一次性展示页，确认保存后再进控制台。
    if (data.recovery_key) {
      recoveryKey.value = data.recovery_key
      recoverySaved.value = false
      recoveryVisible.value = true
      return
    }
    router.replace('/dashboard')
  } catch (error: unknown) {
    const message = apiErrorMessage(error)
    if (isApiError(error) && error.status === 403) {
      tokenError.value = message
      tokenInput.value?.focus()
    } else {
      errorMessage.value = message
    }
  } finally {
    loading.value = false
  }
}

async function copyRecoveryKey(): Promise<void> {
  if (!recoveryKey.value) return
  if (await copyText(recoveryKey.value)) {
    ElMessage.success(t('setup.recoveryKeyCopied'))
  } else {
    ElMessage.error(t('common.copyFailed'))
  }
}

function downloadRecoveryKey(): void {
  if (!recoveryKey.value) return
  const content = `${t('setup.recoveryKeyTitle')}\n\n${recoveryKey.value}\n\n${t('setup.recoveryKeyWarning')}\n`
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

function finishRecovery(): void {
  if (!recoverySaved.value) return
  recoveryVisible.value = false
  recoveryKey.value = ''
  router.replace('/dashboard')
}

function onRestoreFileChange(file: UploadFile): void {
  const raw = file.raw
  if (!raw) return
  if (raw.size > 256 * 1024 * 1024) {
    restoreError.value = t('setup.restoreFileTooLarge')
    restoreFile.value = null
    restoreFileName.value = ''
    restoreUpload.value?.clearFiles()
    return
  }
  if (!/\.(zip|db)$/i.test(raw.name)) {
    restoreError.value = t('setup.restoreFileInvalid')
    restoreFile.value = null
    restoreFileName.value = ''
    restoreUpload.value?.clearFiles()
    return
  }
  restoreError.value = ''
  restoreFile.value = raw
  restoreFileName.value = raw.name
}

async function restoreBackup(): Promise<void> {
  if (!restoreFile.value) {
    restoreError.value = t('setup.restoreFileRequired')
    return
  }
  if (!setupToken.value.trim()) {
    restoreError.value = t('setup.setupTokenRequired')
    return
  }
  try {
    await ElMessageBox.confirm(t('setup.restoreConfirm'), t('setup.restoreConfirmTitle'), {
      confirmButtonText: t('setup.restoreConfirmButton'),
      cancelButtonText: t('common.cancel'),
      type: 'warning'
    })
  } catch (_) {
    return
  }
  restoring.value = true
  restoreError.value = ''
  try {
    const formData = new FormData()
    formData.append('file', restoreFile.value)
    formData.append('backup_password', restorePassword.value)
    const data = await api.post<MessageResult>('/setup/restore', formData, setupHeaders())
    ElMessage({ type: 'success', message: data.message || t('setup.restoreUploaded'), duration: 8000 })
    // 服务重启后由安装页自动判断是否已初始化；如门禁入口来自备份，请查看启动日志。
    window.setTimeout(() => window.location.replace('/install'), 5000)
  } catch (error: unknown) {
    restoreError.value = apiErrorMessage(error)
  } finally {
    restoring.value = false
  }
}
</script>

<style scoped>
.install-shell {
  background: #fff;
}
/* 安装页内容较高，顶部对齐避免居中时首行被裁切。 */
.install-panel {
  min-width: 0;
  align-items: flex-start;
  padding: clamp(24px, 5vh, 56px) 40px 40px;
}
.install-card {
  padding: 28px 40px 28px;
  border: 1px solid var(--kp-border);
  background: #fff;
  box-shadow: 0 24px 60px -48px rgba(15, 23, 42, 0.35);
}
.install-brand {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-bottom: 18px;
  font-size: 17px;
  font-weight: 700;
  letter-spacing: 0.01em;
}
.install-brand img {
  width: 32px;
  height: 32px;
}
.install-head h1 {
  margin: 0 0 8px;
  font-size: 26px;
  line-height: 1.25;
  letter-spacing: -0.02em;
}
.install-head .sub {
  margin: 0 0 18px;
  color: var(--kp-muted);
  font-size: 13px;
  line-height: 1.7;
}
.install-progress {
  display: flex;
  align-items: center;
  gap: 10px;
  margin: 0 0 16px;
  color: var(--kp-muted);
  font-size: 12px;
}
.install-progress-item {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  white-space: nowrap;
}
.install-progress-item b {
  display: grid;
  place-items: center;
  width: 20px;
  height: 20px;
  border: 1px solid #cbd5e1;
  background: #fff;
  color: #64748b;
  font-size: 11px;
  font-weight: 600;
}
.install-progress-item em {
  font-style: normal;
}
.install-progress-item.is-active {
  color: var(--kp-text);
  font-weight: 600;
}
.install-progress-item.is-active b {
  border-color: var(--kp-primary);
  background: var(--kp-primary);
  color: #fff;
}
.install-progress-item.is-done b {
  border-color: var(--kp-primary);
  background: var(--kp-primary-soft);
  color: var(--kp-primary);
}
.install-progress-line {
  flex: 1;
  height: 1px;
  background: var(--kp-border);
}
.install-token {
  margin-bottom: 18px;
  padding: 12px 16px 14px;
  border: 1px solid var(--kp-border);
  border-left: 3px solid var(--kp-primary);
  background: var(--kp-primary-soft);
}
.install-token.has-error {
  border-color: #fecaca;
  border-left-color: var(--kp-red);
  background: #fef2f2;
}
.install-token-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 8px;
}
.install-token-label {
  color: var(--kp-text);
  font-size: 13px;
  font-weight: 600;
}
.install-token-state {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  color: #047857;
  font-size: 12px;
  font-weight: 500;
}
.install-token :deep(.el-input__wrapper) {
  background: #fff;
}
.install-fields {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  column-gap: 32px;
}
.install-group {
  min-width: 0;
}
.install-group-head {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: 0 0 12px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--kp-border);
}
.install-group-head::before {
  content: "";
  flex: none;
  width: 3px;
  height: 14px;
  background: var(--kp-primary);
}
.install-group-head h2 {
  margin: 0;
  font-size: 14px;
  font-weight: 600;
  letter-spacing: 0;
}
.install-fields :deep(.el-form-item) {
  margin-bottom: 12px;
}
.install-fields :deep(.form-help) {
  width: 100%;
}
.install-fields :deep(.el-form-item__label) {
  padding-bottom: 4px;
  color: var(--kp-text);
  font-size: 13px;
}
.install-fields :deep(.el-input__wrapper) {
  padding-left: 14px;
  padding-right: 14px;
}
.form-error {
  width: 100%;
  margin-top: 6px;
  color: #b91c1c;
  font-size: 12px;
  line-height: 1.6;
}
.install-error {
  margin: 4px 0 16px;
}
.install-actions {
  display: flex;
  flex-direction: column;
  align-items: stretch;
  gap: 8px;
  margin-top: 4px;
}
.install-submit {
  width: 100%;
  min-height: 44px;
}
.install-restore-entry {
  align-self: center;
  font-size: 13px;
}
.install-card .auth-hint {
  margin-top: 16px;
  color: #475569;
  font-size: 13px;
}
.install-dialog-sub {
  margin: 0 0 18px;
  color: var(--kp-muted);
  font-size: 13px;
  line-height: 1.7;
}
.install-file {
  display: flex;
  align-items: center;
  gap: 8px;
  width: 100%;
  margin-top: 10px;
  padding: 9px 12px;
  background: #f8fafc;
  color: #334155;
  font-size: 13px;
  word-break: break-all;
}
.install-file .el-icon {
  flex: none;
}
.install-file span {
  display: -webkit-box;
  overflow: hidden;
  -webkit-box-orient: vertical;
  -webkit-line-clamp: 2;
}
.install-risk {
  padding: 12px 14px;
  border: 1px solid #fde68a;
  background: #fffbeb;
}
.install-risk-title {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-bottom: 6px;
  color: #92400e;
  font-size: 13px;
  font-weight: 600;
}
.install-risk ul {
  margin: 0;
  padding-left: 18px;
  color: #78350f;
  font-size: 12px;
  line-height: 1.8;
}
.install-risk-alert {
  margin-top: 12px;
}
.install-restore-submit {
  width: 100%;
  min-height: 44px;
}
.install-restore-submit:not(.is-disabled) {
  border-color: #dc2626;
  background: #dc2626;
}
.install-restore-submit:not(.is-disabled):hover {
  border-color: #b91c1c;
  background: #b91c1c;
}
.install-restore-submit.is-disabled,
.install-restore-submit.is-disabled:hover {
  border-color: #e2e8f0;
  background: #f1f5f9;
  color: #64748b;
}
.recovery-key-box {
  max-height: 40dvh;
  overflow: auto;
  padding: 12px 14px;
  border: 1px solid var(--kp-border);
  background: #f8fafc;
  font-size: 13px;
  line-height: 1.8;
}
@media (max-width: 860px) {
  .install-panel {
    padding: 0 20px 32px;
  }
  .install-card {
    padding: 20px 0 0;
    border: 0;
    box-shadow: none;
  }
  .install-brand {
    margin-bottom: 20px;
  }
  .install-head h1 {
    font-size: 24px;
  }
  .install-progress {
    margin-bottom: 18px;
  }
  /* 令牌是全局门禁，移动端吸顶，避免滚动后找不到输入框。 */
  .install-token {
    position: sticky;
    top: 0;
    z-index: 10;
    margin: 0 -20px 20px;
    padding: 10px 20px 12px;
    border-top: 0;
    border-right: 0;
    border-left: 0;
    background: #fff;
    box-shadow: 0 8px 16px -16px rgba(15, 23, 42, 0.45);
  }
  .install-token .form-help {
    display: none;
  }
  .install-token-head {
    margin-bottom: 6px;
  }
  .install-fields {
    grid-template-columns: 1fr;
    column-gap: 0;
  }
  .install-group + .install-group {
    margin-top: 8px;
  }
  .install-submit,
  .install-restore-submit {
    min-height: 44px;
  }
}
@media (max-width: 360px) {
  .install-progress {
    gap: 6px;
    font-size: 11px;
  }
  .install-progress-item {
    gap: 4px;
  }
  .install-progress-item b {
    width: 18px;
    height: 18px;
    font-size: 10px;
  }
}
</style>
