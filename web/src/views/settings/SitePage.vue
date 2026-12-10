<template>
  <div>
    <div class="page-head">
      <div>
        <h1>{{ t('settings.siteTitle') }}</h1>
      </div>
      <div class="page-actions">
        <el-button :icon="Refresh" circle :loading="loading" @click="reload" />
      </div>
    </div>

    <SettingsCard :title="t('settings.siteTitle')" :sub="t('settings.siteSub')">
      <template #status>
        <span class="tag-soft" :class="sourceTag.class">{{ sourceTag.text }}</span>
      </template>

      <el-alert
        v-if="source === 'config'"
        :title="t('settings.publicURLConfigLocked')"
        type="info"
        :closable="false"
        show-icon
        class="public-url-alert"
      />
      <el-alert
        v-else-if="source === 'auto'"
        :title="t('settings.publicURLAutoPending')"
        type="warning"
        :closable="false"
        show-icon
        class="public-url-alert"
      />

      <SettingRow :title="t('settings.publicURLLabel')" :hint="t('settings.publicURLHint')" stacked>
        <el-input
          v-model="publicURL"
          :placeholder="t('settings.publicURLPlaceholder')"
          :disabled="!editable"
          clearable
        />
      </SettingRow>

      <template #footer>
        <span class="muted public-url-current">
          {{ t('settings.publicURLCurrent', { url: settings?.public_url || t('common.none') }) }}
        </span>
        <el-button type="primary" :loading="saving" :disabled="!editable" @click="save">
          {{ t('settings.publicURLSave') }}
        </el-button>
      </template>
    </SettingsCard>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import SettingsCard from '../../components/settings/SettingsCard.vue'
import SettingRow from '../../components/settings/SettingRow.vue'
import { api } from '../../api'
import { loadSettings } from '../../store'
import { apiErrorMessage } from '../../utils'
import type { Settings as AppSettings } from '../../types'

const { t } = useI18n()

const settings = ref<AppSettings | null>(null)
const publicURL = ref('')
const loading = ref(false)
const saving = ref(false)

const source = computed(() => settings.value?.public_url_source || 'auto')
const editable = computed(() => settings.value?.public_url_editable !== false)

const sourceTag = computed<{ class: string; text: string }>(() => {
  switch (source.value) {
    case 'config':
      return { class: 'tag-blue', text: t('settings.publicURLSourceConfig') }
    case 'settings':
      return { class: 'tag-green', text: t('settings.publicURLSourceSettings') }
    default:
      return { class: 'tag-gray', text: t('settings.publicURLSourceAuto') }
  }
})

function applySettings(data: AppSettings): void {
  settings.value = data
  // 未配置时后端会返回按当前 Host 推导的值，直接填入输入框；保存后即固定。
  publicURL.value = data.public_url || ''
}

async function reload(): Promise<void> {
  loading.value = true
  try {
    applySettings(await loadSettings(true))
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    loading.value = false
  }
}

function validPublicURL(value: string): boolean {
  if (!value) return true
  try {
    const parsed = new URL(value)
    return (parsed.protocol === 'http:' || parsed.protocol === 'https:') && parsed.hostname !== ''
  } catch {
    return false
  }
}

async function save(): Promise<void> {
  const value = publicURL.value.trim().replace(/\/+$/, '')
  if (!validPublicURL(value)) {
    ElMessage.warning(t('settings.publicURLInvalid'))
    return
  }
  saving.value = true
  try {
    const saved = await api.put('/settings', { public_url: value })
    if (saved === null) return
    ElMessage.success(t('settings.publicURLSaved'))
    await reload()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    saving.value = false
  }
}

onMounted(() => {
  void reload()
})
</script>

<style scoped>
.public-url-alert {
  margin: 12px 0 4px;
}

.public-url-current {
  flex: 1 1 auto;
  min-width: 0;
  font-size: 12px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
