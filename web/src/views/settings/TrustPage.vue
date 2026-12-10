<template>
  <div>
    <div class="page-head">
      <div>
        <h1>{{ t('settings.title') }}</h1>
      </div>
      <div class="page-actions">
        <el-button :icon="Refresh" circle :loading="trustLoading" @click="reload" />
      </div>
    </div>

    <SettingsCard :title="t('settings.trustTitle')" :sub="t('settings.trustSub')">
      <el-alert
        type="warning"
        :closable="false"
        show-icon
        :title="t('settings.trustAlert')"
        style="margin-bottom: 16px"
      />

      <el-alert
        v-if="trustError"
        type="error"
        :closable="false"
        show-icon
        :title="trustError"
        style="margin-bottom: 16px"
      />

      <div class="trust-list" :class="{ 'is-empty': !trustedCAs.length }" v-loading="trustLoading">
        <div v-if="!trustedCAs.length" class="trust-empty">
          <el-icon size="28"><Lock /></el-icon>
          <p>{{ t('settings.trustEmpty') }}</p>
        </div>
        <div v-for="row in trustedCAs" :key="row.id" class="trust-item">
          <div class="trust-head">
            <div class="trust-name">
              <el-icon><Lock /></el-icon>
              <span>{{ row.name }}</span>
            </div>
            <el-button text type="danger" size="small" @click="removeTrustedCA(row)">
              {{ t('common.delete') }}
            </el-button>
          </div>
          <div class="trust-subject mono">{{ row.subject }}</div>
          <div class="trust-meta">
            <div class="trust-field">
              <span class="trust-label">{{ t('settings.trustIssuer') }}</span>
              <span class="trust-value mono">{{ row.issuer }}</span>
            </div>
            <div class="trust-field">
              <span class="trust-label">{{ t('settings.trustExpires') }}</span>
              <span class="trust-value">{{ formatDate(row.not_after) }}</span>
            </div>
          </div>
          <div class="trust-field trust-fingerprint">
            <span class="trust-label">{{ t('settings.trustFingerprint') }}</span>
            <span class="trust-value mono">{{ row.fingerprint }}</span>
          </div>
        </div>
      </div>
      <div class="form-help" style="margin-top: 12px">{{ t('settings.trustBuiltinNote') }}</div>

      <template #footer>
        <div class="footer-actions">
          <div class="footer-action-group">
            <el-button :icon="Download" @click="downloadTrustBundle">{{ t('settings.trustDownload') }}</el-button>
          </div>
          <div class="footer-action-group">
            <el-button type="primary" :icon="Upload" @click="openTrustDialog">{{ t('settings.trustImport') }}</el-button>
          </div>
        </div>
      </template>
    </SettingsCard>

    <!-- 导入内部 CA -->
    <el-dialog v-model="trustVisible" :title="t('settings.trustImportTitle')" width="640px" destroy-on-close>
      <p class="muted" style="margin-top: 0">{{ t('settings.trustImportHint') }}</p>
      <el-form label-position="top">
        <el-form-item :label="t('settings.trustName')">
          <el-input v-model="trustForm.name" maxlength="128" :placeholder="t('settings.trustNamePlaceholder')" />
        </el-form-item>
        <el-form-item :label="t('settings.trustPEM')" required>
          <div class="flex gap-10 wrap" style="margin-bottom: 8px; width: 100%">
            <el-upload
              :auto-upload="false"
              :show-file-list="false"
              accept=".pem,.crt,.cer,.txt"
              :on-change="onTrustFileChange"
            >
              <el-button :icon="Upload">{{ t('settings.trustChooseFile') }}</el-button>
            </el-upload>
            <span class="muted" style="font-size: 12px; align-self: center">{{ t('settings.trustFileHint') }}</span>
          </div>
          <el-input
            v-model="trustForm.cert_pem"
            type="textarea"
            :rows="10"
            class="mono"
            :placeholder="t('settings.trustPEMPlaceholder')"
          />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="trustVisible = false">{{ t('settings.cancel') }}</el-button>
        <el-button type="primary" :loading="trustSaving" @click="importTrustedCA">{{ t('settings.trustImport') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import type { UploadFile } from 'element-plus'
import { Download, Lock, Refresh, Upload } from '@element-plus/icons-vue'
import SettingsCard from '../../components/settings/SettingsCard.vue'
import { api, downloadFile, errorText } from '../../api'
import { formatDate, apiErrorMessage } from '../../utils'
import type { TrustedCA } from '../../types'

const { t } = useI18n()

const trustedCAs = ref<TrustedCA[]>([])
const trustLoading = ref(false)
const trustVisible = ref(false)
const trustSaving = ref(false)
const trustForm = reactive({ name: '', cert_pem: '' })
const trustError = ref('')

async function loadTrustedCAs(): Promise<void> {
  trustLoading.value = true
  try {
    trustedCAs.value = await api.get<TrustedCA[]>('/trusted-cas')
    trustError.value = ''
  } catch (error: unknown) {
    trustedCAs.value = []
    trustError.value = apiErrorMessage(error, t('common.loadFailed'))
    ElMessage.error(trustError.value)
    console.warn('failed to load trusted CAs', error)
  } finally {
    trustLoading.value = false
  }
}

function openTrustDialog(): void {
  trustForm.name = ''
  trustForm.cert_pem = ''
  trustVisible.value = true
}

async function onTrustFileChange(file: UploadFile): Promise<void> {
  const raw = file.raw
  if (!raw) return
  if (raw.size > 1024 * 1024) {
    ElMessage.warning(t('settings.trustFileTooLarge'))
    return
  }
  try {
    trustForm.cert_pem = await raw.text()
  } catch {
    ElMessage.error(t('settings.trustFileReadFailed'))
  }
}

async function importTrustedCA(): Promise<void> {
  if (!trustForm.cert_pem.trim()) {
    ElMessage.warning(t('settings.trustPEMRequired'))
    return
  }
  trustSaving.value = true
  try {
    const result = await api.post<{ message?: string; count?: number }>('/trusted-cas/import', {
      name: trustForm.name.trim(),
      cert_pem: trustForm.cert_pem
    })
    trustVisible.value = false
    await loadTrustedCAs()
    ElMessage.success(result?.message || t('settings.trustImported'))
  } catch (error: unknown) {
    ElMessage.error(errorText(error))
  } finally {
    trustSaving.value = false
  }
}

async function removeTrustedCA(item: TrustedCA): Promise<void> {
  try {
    await ElMessageBox.confirm(t('settings.trustDeleteConfirm', { name: item.name }), t('settings.trustDeleteTitle'), {
      confirmButtonText: t('common.delete'),
      cancelButtonText: t('settings.cancel'),
      type: 'warning'
    })
  } catch {
    return
  }
  try {
    await api.delete(`/trusted-cas/${item.id}`)
    await loadTrustedCAs()
    ElMessage.success(t('settings.trustDeleted'))
  } catch (error: unknown) {
    ElMessage.error(errorText(error))
  }
}

async function downloadTrustBundle(): Promise<void> {
  try {
    await downloadFile('/trusted-cas/bundle', 'lactssl-trusted-ca-bundle.pem')
  } catch (error: unknown) {
    ElMessage.error(errorText(error))
  }
}

async function reload(): Promise<void> {
  try {
    await loadTrustedCAs()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  }
}

onMounted(() => {
  void reload()
})
</script>

<style scoped>
/* 信任链使用自适应列表而不是固定列表格，避免长主题与指纹把操作列挤出视口。 */
.trust-list {
  display: flex;
  flex-direction: column;
  min-height: 160px;
  border: 1px solid var(--kp-border);
  border-radius: 12px;
  overflow: hidden;
  background: #fff;
}

/* 没有数据时让空状态区域撑满卡片剩余高度。 */
.trust-list.is-empty {
  flex: 1 1 auto;
}

.trust-empty {
  flex: 1 1 auto;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 44px 16px;
  color: #94a3b8;
}

.trust-empty p {
  margin: 10px 0 0;
}

.trust-item {
  flex: none;
  display: grid;
  gap: 8px;
  padding: 14px 16px;
  border-top: 1px solid #f1f5f9;
  transition: background 0.15s ease;
}

.trust-item:first-child {
  border-top: 0;
}

.trust-item:hover {
  background: #f8fbff;
}

.trust-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}

.trust-name {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
  font-size: 14px;
  font-weight: 600;
  line-height: 1.5;
  word-break: break-word;
}

.trust-name .el-icon {
  flex: none;
  color: #64748b;
}

.trust-head > .el-button {
  flex: none;
  margin-top: -4px;
}

.trust-subject {
  color: var(--kp-muted);
  font-size: 12px;
  line-height: 1.6;
  word-break: break-all;
}

.trust-meta {
  display: grid;
  grid-template-columns: minmax(0, 1.5fr) minmax(150px, 1fr);
  gap: 6px 24px;
}

.trust-field {
  display: grid;
  grid-template-columns: 88px minmax(0, 1fr);
  align-items: start;
  gap: 8px;
  font-size: 12px;
  line-height: 1.6;
}

.trust-label {
  color: #94a3b8;
}

.trust-value {
  min-width: 0;
  color: #334155;
  word-break: break-all;
}

.trust-fingerprint .trust-value {
  font-size: 11px;
}

@media (max-width: 1200px) {
  .trust-meta {
    grid-template-columns: minmax(0, 1fr);
  }
}

@media (max-width: 640px) {
  .trust-field {
    grid-template-columns: minmax(0, 1fr);
    gap: 2px;
  }
}
</style>
