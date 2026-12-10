<template>
  <div>
    <div class="page-head">
      <div>
        <h1>{{ t('settings.title') }}</h1>
      </div>
      <div class="page-actions">
        <el-button :icon="Refresh" circle :loading="loading" @click="reload" />
      </div>
    </div>

    <SettingsCard :title="t('settings.cryptoTitle')" :sub="t('settings.cryptoSub')">
      <SettingRow
        :title="t('settings.cryptoStatus')"
        :hint="t('settings.cryptoRecoveryKey') + ': ' + (!crypto.loaded ? t('common.none') : crypto.recoveryKeySet ? t('settings.cryptoRecoveryKeySet') : t('settings.cryptoRecoveryKeyMissing'))"
      >
        <div class="flex gap-10 wrap" style="align-items: center">
          <span class="tag-soft" :class="cryptoTagClass">{{ cryptoTagText }}</span>
          <el-button v-if="cryptoLocked" type="warning" plain @click="goUnlock">{{ t('settings.cryptoUnlock') }}</el-button>
          <el-button v-else-if="crypto.loaded && !crypto.initialized" type="primary" plain @click="openCryptoInit">{{
            t('settings.cryptoInitialize')
          }}</el-button>
          <el-button v-else-if="crypto.loaded" type="primary" plain @click="openCryptoChangePassphrase">{{
            t('settings.cryptoChangePassphrase')
          }}</el-button>
        </div>
      </SettingRow>
      <div v-if="crypto.initialized && crypto.keyId" class="crypto-meta">
        <span class="muted mono">{{ t('settings.cryptoKeyId') }}: {{ crypto.keyId }}</span>
      </div>
    </SettingsCard>

    <!-- 初始化数据库加密 -->
    <el-dialog v-model="cryptoInitVisible" :title="t('settings.cryptoInitTitle')" width="480px">
      <p class="muted" style="margin-top: 0; line-height: 1.8">{{ t('settings.cryptoInitDesc') }}</p>
      <el-form label-position="top">
        <el-form-item :label="t('settings.cryptoPassphrase')">
          <el-input
            v-model="cryptoInitForm.passphrase"
            type="password"
            show-password
            autocomplete="new-password"
            :placeholder="t('settings.cryptoPassphrasePlaceholder')"
          />
        </el-form-item>
        <el-form-item :label="t('settings.cryptoPassphraseConfirm')">
          <el-input
            v-model="cryptoInitForm.confirm"
            type="password"
            show-password
            autocomplete="new-password"
            @keyup.enter="submitCryptoInit"
          />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="cryptoInitVisible = false">{{ t('settings.cancel') }}</el-button>
        <el-button type="primary" :loading="cryptoInitLoading" @click="submitCryptoInit">
          {{ t('settings.cryptoInitialize') }}
        </el-button>
      </template>
    </el-dialog>

    <!-- 修改数据库加密口令 -->
    <el-dialog v-model="cryptoChangeVisible" :title="t('settings.cryptoChangeTitle')" width="480px">
      <p class="muted" style="margin-top: 0; line-height: 1.8">{{ t('settings.cryptoChangeDesc') }}</p>
      <el-form label-position="top">
        <el-form-item :label="t('settings.cryptoCurrentPassphrase')">
          <el-input
            v-model="cryptoChangeForm.current"
            type="password"
            show-password
            autocomplete="current-password"
            :placeholder="t('settings.cryptoCurrentPassphrasePlaceholder')"
          />
        </el-form-item>
        <el-form-item :label="t('settings.cryptoNewPassphrase')">
          <el-input
            v-model="cryptoChangeForm.next"
            type="password"
            show-password
            autocomplete="new-password"
            :placeholder="t('settings.cryptoNewPassphrasePlaceholder')"
          />
        </el-form-item>
        <el-form-item :label="t('settings.cryptoNewPassphraseConfirm')">
          <el-input
            v-model="cryptoChangeForm.confirm"
            type="password"
            show-password
            autocomplete="new-password"
            @keyup.enter="submitCryptoChange"
          />
        </el-form-item>
        <ReauthFields
          v-model:password="cryptoChangeForm.password"
        />
      </el-form>
      <template #footer>
        <el-button @click="cryptoChangeVisible = false">{{ t('settings.cancel') }}</el-button>
        <el-button type="primary" :loading="cryptoChangeLoading" @click="submitCryptoChange">
          {{ t('settings.save') }}
        </el-button>
      </template>
    </el-dialog>

    <!-- 一次性展示数据库加密恢复密钥 -->
    <el-dialog
      v-model="cryptoRecoveryVisible"
      :title="t('settings.cryptoRecoveryKeyTitle')"
      width="520px"
      :show-close="false"
      :close-on-click-modal="false"
      :close-on-press-escape="false"
    >
      <el-alert
        :title="t('settings.cryptoRecoveryKeyWarning')"
        type="warning"
        :closable="false"
        show-icon
        style="margin-bottom: 16px"
      />
      <p class="muted" style="margin-top: 0; line-height: 1.8">{{ t('settings.cryptoRecoveryKeyDesc') }}</p>
      <div class="totp-secret" style="align-items: flex-start">
        <span class="mono break-all">{{ cryptoRecoveryKey }}</span>
      </div>
      <div class="flex gap-10 wrap" style="margin-top: 14px">
        <el-button :icon="Document" @click="copyCryptoRecoveryKey">{{ t('settings.cryptoCopyKey') }}</el-button>
        <el-button :icon="Download" @click="downloadCryptoRecoveryKey">{{ t('settings.cryptoDownloadKey') }}</el-button>
      </div>
      <el-checkbox v-model="cryptoRecoverySaved" style="margin-top: 18px; display: block">
        {{ t('settings.cryptoRecoveryKeySaved') }}
      </el-checkbox>
      <template #footer>
        <el-button type="primary" :disabled="!cryptoRecoverySaved" @click="finishCryptoRecovery">
          {{ t('settings.cryptoDone') }}
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'
import { Document, Download, Refresh } from '@element-plus/icons-vue'
import ReauthFields from '../../components/ReauthFields.vue'
import SettingsCard from '../../components/settings/SettingsCard.vue'
import SettingRow from '../../components/settings/SettingRow.vue'
import { api, copyText, errorText } from '../../api'
import { loadCryptoStatus, state } from '../../store'
import { apiErrorMessage } from '../../utils'

const { t } = useI18n()
const router = useRouter()

const loading = ref(false)

const crypto = computed(() => state.crypto)
const cryptoLocked = computed(() => crypto.value.initialized && !crypto.value.unlocked)
const cryptoTagClass = computed(() => {
  if (!crypto.value.loaded) return 'tag-gray'
  if (!crypto.value.initialized) return 'tag-gray'
  if (!crypto.value.unlocked) return 'tag-red'
  return 'tag-green'
})
const cryptoTagText = computed(() => {
  if (!crypto.value.loaded) return t('settings.cryptoUnknown')
  if (!crypto.value.initialized) return t('settings.cryptoNotConfigured')
  if (!crypto.value.unlocked) return t('settings.cryptoLocked')
  return t('settings.cryptoEnabled')
})
const cryptoInitVisible = ref(false)
const cryptoInitLoading = ref(false)
const cryptoInitForm = reactive({ passphrase: '', confirm: '' })
const cryptoChangeVisible = ref(false)
const cryptoChangeLoading = ref(false)
const cryptoChangeForm = reactive({
  current: '',
  next: '',
  confirm: '',
  password: ''
})
const cryptoRecoveryVisible = ref(false)
const cryptoRecoveryKey = ref('')
const cryptoRecoverySaved = ref(false)

async function loadCryptoInfo(): Promise<void> {
  try {
    await loadCryptoStatus(true)
  } catch (_) {
    // 旧后端没有加密接口时保持未启用状态，不影响设置页其他功能。
  }
}

async function reload(): Promise<void> {
  loading.value = true
  try {
    await loadCryptoInfo()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  void reload()
})

function validReauth(form: { password: string }): boolean {
  if (!form.password) {
    ElMessage.warning(t('settings.reauthPasswordRequired'))
    return false
  }
  return true
}

function goUnlock(): void {
  router.push({ path: '/unlock', query: { redirect: '/settings/crypto' } })
}

function openCryptoInit(): void {
  if (cryptoLocked.value) {
    goUnlock()
    return
  }
  cryptoInitForm.passphrase = ''
  cryptoInitForm.confirm = ''
  cryptoInitVisible.value = true
}

async function submitCryptoInit(): Promise<void> {
  if ((cryptoInitForm.passphrase || '').length < 8) {
    ElMessage.warning(t('settings.cryptoPassphraseMin'))
    return
  }
  if (cryptoInitForm.passphrase !== cryptoInitForm.confirm) {
    ElMessage.warning(t('settings.cryptoPassphraseMismatch'))
    return
  }
  cryptoInitLoading.value = true
  try {
    const data = await api.post<{ recovery_key: string }>('/crypto/initialize', {
      passphrase: cryptoInitForm.passphrase
    })
    cryptoInitVisible.value = false
    cryptoInitForm.passphrase = ''
    cryptoInitForm.confirm = ''
    ElMessage.success(t('settings.cryptoInitSuccess'))
    await loadCryptoInfo()
    if (data?.recovery_key) {
      cryptoRecoveryKey.value = data.recovery_key
      cryptoRecoverySaved.value = false
      cryptoRecoveryVisible.value = true
    }
  } catch (error: unknown) {
    if (!handleCryptoLocked(error)) ElMessage.error(errorText(error))
  } finally {
    cryptoInitLoading.value = false
  }
}

function openCryptoChangePassphrase(): void {
  if (cryptoLocked.value) {
    goUnlock()
    return
  }
  cryptoChangeForm.current = ''
  cryptoChangeForm.next = ''
  cryptoChangeForm.confirm = ''
  cryptoChangeForm.password = ''
  cryptoChangeVisible.value = true
}

async function submitCryptoChange(): Promise<void> {
  if (!cryptoChangeForm.current) {
    ElMessage.warning(t('settings.cryptoCurrentRequired'))
    return
  }
  if ((cryptoChangeForm.next || '').length < 8) {
    ElMessage.warning(t('settings.cryptoPassphraseMin'))
    return
  }
  if (cryptoChangeForm.next !== cryptoChangeForm.confirm) {
    ElMessage.warning(t('settings.cryptoPassphraseMismatch'))
    return
  }
  if (!validReauth(cryptoChangeForm)) return
  cryptoChangeLoading.value = true
  try {
    await api.post('/crypto/change-passphrase', {
      current_passphrase: cryptoChangeForm.current,
      new_passphrase: cryptoChangeForm.next,
      password: cryptoChangeForm.password
    })
    cryptoChangeVisible.value = false
    cryptoChangeForm.current = ''
    cryptoChangeForm.next = ''
    cryptoChangeForm.confirm = ''
    cryptoChangeForm.password = ''
    ElMessage.success(t('settings.cryptoChanged'))
    await loadCryptoInfo()
  } catch (error: unknown) {
    if (!handleCryptoLocked(error)) ElMessage.error(errorText(error))
  } finally {
    cryptoChangeLoading.value = false
  }
}

// handleCryptoLocked 统一处理 423：提示后跳转解锁页，避免误报普通错误。
function handleCryptoLocked(error: unknown): boolean {
  const locked = error instanceof Error && 'locked' in error && error.locked === true
  if (!locked) return false
  ElMessage.warning(t('settings.cryptoLockedNotice'))
  goUnlock()
  return true
}

async function copyCryptoRecoveryKey(): Promise<void> {
  if (!cryptoRecoveryKey.value) return
  if (await copyText(cryptoRecoveryKey.value)) {
    ElMessage.success(t('settings.cryptoCopied'))
  } else {
    ElMessage.error(t('common.copyFailed'))
  }
}

function downloadCryptoRecoveryKey(): void {
  if (!cryptoRecoveryKey.value) return
  const content = `${t('settings.cryptoRecoveryKeyTitle')}\n\n${cryptoRecoveryKey.value}\n\n${t('settings.cryptoRecoveryKeyWarning')}\n`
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

function finishCryptoRecovery(): void {
  if (!cryptoRecoverySaved.value) return
  cryptoRecoveryVisible.value = false
  cryptoRecoveryKey.value = ''
}
</script>

<style scoped>
.crypto-meta {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  padding: 8px 2px 0;
}

/* 恢复密钥展示沿用原设置页的密钥块样式 */
.totp-secret {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  background: #f8fafc;
  border-radius: 10px;
  padding: 10px 14px;
  font-size: 13px;
}
</style>
