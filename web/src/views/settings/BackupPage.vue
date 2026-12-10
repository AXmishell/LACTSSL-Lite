<template>
  <div>
    <div class="page-head">
      <div><h1>{{ t('settings.title') }}</h1></div>
      <div class="page-actions">
        <el-button :icon="Refresh" circle :loading="loading" @click="reload" />
      </div>
    </div>

    <SettingsCard :title="t('settings.tabBackup')">
      <SettingRow :title="t('settings.backupDownloadTitle')" :hint="t('settings.backupDownloadSub')" />
      <SettingRow :title="t('settings.backupRestoreTitle')" :hint="t('settings.backupRestoreSub')" />

      <div class="backup-meta">
        <div class="about-line">
          <span>{{ t('settings.backupDatabaseSize') }}</span>
          <span class="mono">{{ backup ? formatBytes(backup.database_size) : t('common.none') }}</span>
        </div>
        <div class="about-line">
          <span>{{ t('settings.backupConfigFile') }}</span>
          <span class="tag-soft" :class="backup?.config_included ? 'tag-green' : 'tag-gray'">
            {{ backup?.config_included ? t('settings.backupConfigIncluded') : t('settings.backupConfigMissing') }}
          </span>
        </div>
        <div class="about-line">
          <span>{{ t('settings.backupLastBackup') }}</span>
          <span class="mono">{{ formatDate(backup?.last_backup_at) }}</span>
        </div>
      </div>

      <el-alert
        v-if="backupError"
        type="error"
        :closable="false"
        show-icon
        :title="backupError"
        style="margin-top: 16px"
      />
      <el-alert
        v-if="backup?.pending_restore"
        type="warning"
        :closable="false"
        show-icon
        :title="t('settings.backupPending')"
        style="margin-top: 16px"
      />
      <el-alert
        type="warning"
        :closable="false"
        show-icon
        :title="t('settings.backupWarning')"
        style="margin-top: 16px"
      />

      <template #footer>
        <div class="footer-actions">
          <div class="footer-action-group">
            <el-button type="primary" :loading="backupDownloading" @click="openBackupDialog">
              {{ t('settings.backupDownload') }}
            </el-button>
          </div>
          <div class="footer-action-group">
            <el-button type="danger" plain @click="openRestore">{{ t('settings.backupRestore') }}</el-button>
          </div>
        </div>
      </template>
    </SettingsCard>

    <!-- 下载备份 -->
    <el-dialog v-model="backupDialogVisible" :title="t('settings.backupDialogTitle')" width="460px" @closed="resetBackupDialog">
      <p class="muted" style="margin-top: 0">{{ t('settings.backupPasswordHint') }}</p>
      <el-form label-position="top">
        <el-form-item :label="t('settings.backupPassword')">
          <el-input
            v-model="backupPassword"
            type="password"
            show-password
            autocomplete="new-password"
            :placeholder="t('settings.backupPasswordPlaceholder')"
          />
        </el-form-item>
        <el-form-item v-if="backupPassword" :label="t('settings.backupPasswordConfirm')">
          <el-input v-model="backupPasswordConfirm" type="password" show-password autocomplete="new-password" />
        </el-form-item>
        <ReauthFields
          v-model:password="backupReauth.password"
        />
      </el-form>
      <el-alert
        type="info"
        :closable="false"
        show-icon
        :title="t('settings.backupPasswordKeep')"
        style="margin-top: 4px"
      />
      <el-alert
        type="warning"
        :closable="false"
        show-icon
        :title="t('settings.backupSecurityHint')"
        style="margin-top: 8px"
      />
      <template #footer>
        <el-button @click="backupDialogVisible = false">{{ t('settings.cancel') }}</el-button>
        <el-button type="primary" :loading="backupDownloading" @click="downloadBackup">
          {{ t('settings.backupDownload') }}
        </el-button>
      </template>
    </el-dialog>

    <!-- 恢复备份 -->
    <el-dialog v-model="restoreVisible" :title="t('settings.restoreDialogTitle')" width="520px" @closed="resetRestore">
      <el-alert
        type="warning"
        :closable="false"
        show-icon
        :title="t('settings.restoreWarning')"
        style="margin-bottom: 16px"
      />
      <el-upload
        ref="restoreUpload"
        drag
        :auto-upload="false"
        :show-file-list="false"
        accept=".zip,.db"
        :on-change="onRestoreFileChange"
      >
        <el-icon class="el-icon--upload"><UploadFilled /></el-icon>
        <div class="el-upload__text">{{ t('settings.restoreDrop') }}</div>
        <template #tip>
          <div class="el-upload__tip">{{ t('settings.restoreFileTip') }}</div>
        </template>
      </el-upload>
      <div v-if="restoreFileName" class="restore-file">
        <el-icon><Document /></el-icon>
        <span class="mono">{{ t('settings.restoreSelected') }}</span>
        <span class="restore-file-name">{{ restoreFileName }}</span>
      </div>
      <el-form label-position="top" style="margin-top: 16px">
        <el-form-item :label="t('settings.restoreDecryptPassword')">
          <el-input
            v-model="restoreBackupPassword"
            type="password"
            show-password
            autocomplete="off"
            :placeholder="t('settings.restoreDecryptPlaceholder')"
          />
          <div class="form-help">{{ t('settings.restoreDecryptHint') }}</div>
        </el-form-item>
        <ReauthFields
          v-model:password="restoreReauth.password"
        />
      </el-form>
      <template #footer>
        <el-button @click="restoreVisible = false">{{ t('settings.cancel') }}</el-button>
        <el-button
          type="danger"
          :loading="restoring"
          :disabled="!restoreFile"
          @click="restoreBackup"
        >
          {{ t('settings.confirmRestore') }}
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { onMounted, onUnmounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import type { UploadFile, UploadInstance } from 'element-plus'
import { Document, Refresh, UploadFilled } from '@element-plus/icons-vue'
import ReauthFields from '../../components/ReauthFields.vue'
import SettingsCard from '../../components/settings/SettingsCard.vue'
import SettingRow from '../../components/settings/SettingRow.vue'
import { api, downloadFile, errorText } from '../../api'
import { apiErrorMessage, formatDate } from '../../utils'
import type { BackupInfo, MessageResult } from '../../types'

const { t } = useI18n()

const loading = ref(false)
const backup = ref<BackupInfo | null>(null)
const backupError = ref('')
const backupDownloading = ref(false)
const backupDialogVisible = ref(false)
const backupPassword = ref('')
const backupPasswordConfirm = ref('')
const backupReauth = reactive({ password: '' })
const restoreVisible = ref(false)
const restoreUpload = ref<UploadInstance>()
const restoreFile = ref<File | null>(null)
const restoreFileName = ref('')
const restoreBackupPassword = ref('')
const restoreReauth = reactive({ password: '' })
const restoring = ref(false)
let restoreTimer: number | undefined

function formatBytes(bytes?: number): string {
  if (!bytes || bytes < 0) return t('common.none')
  const units = ['B', 'KB', 'MB', 'GB']
  let value = bytes
  let index = 0
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024
    index++
  }
  return `${value.toFixed(index === 0 ? 0 : 1)} ${units[index]}`
}

async function loadBackupInfo(): Promise<void> {
  try {
    backup.value = await api.get<BackupInfo>('/settings/backup')
    backupError.value = ''
  } catch (error: unknown) {
    backup.value = null
    backupError.value = apiErrorMessage(error, t('common.loadFailed'))
    ElMessage.error(backupError.value)
    console.warn('failed to load backup info', error)
  }
}

function openBackupDialog(): void {
  backupPassword.value = ''
  backupPasswordConfirm.value = ''
  backupReauth.password = ''
  backupDialogVisible.value = true
}

function resetBackupDialog(): void {
  backupPassword.value = ''
  backupPasswordConfirm.value = ''
  backupReauth.password = ''
}

async function downloadBackup(): Promise<void> {
  const password = backupPassword.value
  if (!password) {
    ElMessage.warning(t('settings.backupPasswordRequired'))
    return
  }
  if (password.length < 8) {
    ElMessage.warning(t('settings.backupPasswordMin'))
    return
  }
  if (password !== backupPasswordConfirm.value) {
    ElMessage.warning(t('settings.backupPasswordMismatch'))
    return
  }
  if (!validReauth(backupReauth)) return
  try {
    backupDownloading.value = true
    const stamp = new Date().toISOString().slice(0, 19).replace(/[-:]/g, '').replace('T', '-')
    const label = '-encrypted'
    await downloadFile('/settings/backup/download', `lactssl-backup-${stamp}${label}.zip`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ password, account_password: backupReauth.password })
    })
    backupDialogVisible.value = false
    ElMessage.success(t('settings.backupDownloaded'))
    await loadBackupInfo()
  } catch (error: unknown) {
    ElMessage.error(errorText(error))
  } finally {
    backupDownloading.value = false
  }
}

function openRestore(): void {
  resetRestore()
  restoreVisible.value = true
}

function resetRestore(): void {
  restoreFile.value = null
  restoreFileName.value = ''
  restoreBackupPassword.value = ''
  restoreReauth.password = ''
  restoreUpload.value?.clearFiles()
}

function onRestoreFileChange(file: UploadFile): void {
  const raw = file.raw
  if (!raw) return
  if (raw.size > 256 * 1024 * 1024) {
    ElMessage.warning(t('settings.restoreFileTooLarge'))
    restoreUpload.value?.clearFiles()
    restoreFile.value = null
    restoreFileName.value = ''
    return
  }
  restoreFile.value = raw
  restoreFileName.value = raw.name
}

async function restoreBackup(): Promise<void> {
  if (!restoreFile.value) {
    ElMessage.warning(t('settings.restoreFileRequired'))
    return
  }
  if (!validReauth(restoreReauth)) return
  restoring.value = true
  try {
    const form = new FormData()
    form.append('file', restoreFile.value)
    form.append('backup_password', restoreBackupPassword.value)
    form.append('account_password', restoreReauth.password)
    const data = await api.post<MessageResult>('/settings/backup/restore', form, {
      'X-LACTSSL-Lite-REAUTH-PASSWORD': restoreReauth.password
    })
    restoreVisible.value = false
    ElMessage.success(data.message || t('settings.restoreUploaded'))
    if (data.restarting) {
      // 服务会在约 1.5 秒后优雅退出，由进程管理器拉起；稍后跳转登录页。
      restoreTimer = window.setTimeout(() => {
        window.location.replace('/login')
      }, 5000)
    } else {
      await loadBackupInfo()
    }
  } catch (error: unknown) {
    ElMessage.error(errorText(error))
  } finally {
    restoring.value = false
  }
}

function validReauth(form: { password: string }): boolean {
  if (!form.password) {
    ElMessage.warning(t('settings.reauthPasswordRequired'))
    return false
  }
  return true
}

async function reload(): Promise<void> {
  loading.value = true
  try {
    await loadBackupInfo()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  reload()
})

onUnmounted(() => {
  if (restoreTimer !== undefined) window.clearTimeout(restoreTimer)
})
</script>

<style scoped>
.backup-meta {
  margin-top: 8px;
}
.restore-file {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-top: 12px;
  padding: 10px 14px;
  border-radius: 10px;
  background: #f8fafc;
  font-size: 13px;
  color: #64748b;
}
.restore-file-name {
  color: #0f172a;
  word-break: break-all;
}
</style>
