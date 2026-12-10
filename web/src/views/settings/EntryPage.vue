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

    <SettingsCard :title="t('settings.entryTitle')" :sub="t('settings.entrySub')">
      <el-form :model="entryForm" label-position="top" class="entry-form">
        <el-form-item>
          <el-input
            v-model="entryForm.entry"
            :aria-label="t('settings.entryTitle')"
            :placeholder="settings?.entry || t('settings.entryPlaceholder')"
          />
          <div class="form-help">{{ t('settings.entryHelp') }}</div>
        </el-form-item>
        <el-button type="primary" :loading="savingEntry" @click="saveEntry">{{ t('settings.updateEntry') }}</el-button>
      </el-form>
    </SettingsCard>

    <el-dialog v-model="entryReauthVisible" :title="t('settings.updateEntry')" width="420px" destroy-on-close>
      <ReauthFields
        v-model:password="entryReauth.password"
      />
      <template #footer>
        <el-button @click="entryReauthVisible = false">{{ t('settings.cancel') }}</el-button>
        <el-button type="primary" :loading="savingEntry" @click="confirmSaveEntry">{{ t('settings.updateEntry') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import ReauthFields from '../../components/ReauthFields.vue'
import SettingsCard from '../../components/settings/SettingsCard.vue'
import { api } from '../../api'
import { loadSettings } from '../../store'
import { apiErrorMessage } from '../../utils'
import type { MessageResult, Settings as AppSettings } from '../../types'

const { t } = useI18n()

const settings = ref<AppSettings | null>(null)
const loading = ref(false)
const savingEntry = ref(false)

const entryForm = reactive({ entry: '' })
const entryReauth = reactive({ password: '' })
const entryReauthVisible = ref(false)

function applySettings(data: AppSettings): void {
  settings.value = data
  // 默认填入当前入口，便于直接编辑。
  entryForm.entry = data.entry || ''
}

async function load(force: boolean): Promise<void> {
  loading.value = true
  try {
    applySettings(await loadSettings(force))
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    loading.value = false
  }
}

function reload(): void {
  void load(true)
}

function validReauth(form: { password: string }): boolean {
  if (!form.password) {
    ElMessage.warning(t('settings.reauthPasswordRequired'))
    return false
  }
  return true
}

async function saveEntry(): Promise<void> {
  const entry = entryForm.entry.trim().replace(/^\/+|\/+$/g, '')
  entryForm.entry = entry
  if (!/^[a-zA-Z0-9_-]{8,32}$/.test(entry)) {
    ElMessage.warning(t('settings.entryFormat'))
    return
  }
  if (['api', 'assets', 'healthz', 'static'].includes(entry.toLowerCase())) {
    ElMessage.warning(t('settings.entryReserved', { entry }))
    return
  }
  try {
    await ElMessageBox.confirm(t('settings.entryConfirm'), t('settings.entryConfirmTitle'), {
      confirmButtonText: t('settings.entryConfirmButton'),
      cancelButtonText: t('settings.cancel'),
      type: 'warning'
    })
  } catch {
    return
  }
  entryReauth.password = ''
  entryReauthVisible.value = true
}

async function confirmSaveEntry(): Promise<void> {
  if (!validReauth(entryReauth)) return
  const entry = entryForm.entry.trim().replace(/^\/+|\/+$/g, '')
  savingEntry.value = true
  try {
    await api.post<MessageResult>('/security/entry', {
      entry,
      password: entryReauth.password
    })
    entryReauthVisible.value = false
    entryReauth.password = ''
    ElMessage.success(t('settings.entryUpdated'))
    setTimeout(() => {
      // 入口变更后重新加载，让服务端把新入口注入页面。
      window.location.replace('/dashboard')
    }, 700)
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    savingEntry.value = false
  }
}

onMounted(() => {
  void load(false)
})
</script>

<style scoped>
.entry-form {
  width: 100%;
}
.entry-form :deep(.el-form-item:last-of-type) {
  margin-bottom: 12px;
}
</style>
