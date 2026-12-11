<template>
  <div>
    <div class="page-head">
      <div>
        <h1>{{ t('settings.runtimeConfigTitle') }}</h1>
      </div>
      <div class="page-actions">
        <el-button :icon="Refresh" circle :loading="loading" @click="reload" />
      </div>
    </div>

    <el-alert
      v-if="restartRequired"
      :title="t('settings.runtimeConfigRestart')"
      type="warning"
      :closable="false"
      show-icon
      class="runtime-alert"
    />

    <div v-if="runtime" class="runtime-grid">
      <div class="runtime-grid__main">
        <SettingsCard :title="t('settings.runtimeSessionTitle')">
          <SettingRow :title="t('settings.runtimeSessionPersistence')" :hint="t('settings.runtimeSessionPersistenceHint')">
            <el-switch v-model="runtime.session_persistence" />
          </SettingRow>
        </SettingsCard>

        <SettingsCard
          v-for="card in pluginCards"
          :key="card.key"
          :title="card.label"
          :sub="t('settings.runtimePluginsSub')"
        >
          <SettingRow :title="t('settings.runtimePluginEnabled')">
            <el-switch v-model="card.settings.enabled" />
          </SettingRow>
          <SettingRow :title="t('settings.runtimePluginDir')">
            <el-input v-model="card.settings.dir" clearable />
          </SettingRow>
          <SettingRow :title="t('settings.runtimePluginSandbox')">
            <el-select v-model="card.settings.sandbox" style="width: 180px">
              <el-option label="strict" value="strict" />
              <el-option label="basic" value="basic" />
              <el-option label="off" value="off" />
            </el-select>
          </SettingRow>
          <SettingRow :title="t('settings.runtimePluginMemory')">
            <el-input-number v-model="card.settings.memory_limit_mb" :min="0" :max="4096" />
          </SettingRow>
          <SettingRow :title="t('settings.runtimePluginTimeout')">
            <el-input-number v-model="card.settings.timeout_seconds" :min="1" :max="600" />
          </SettingRow>
          <SettingRow :title="t('settings.runtimePluginOutput')">
            <el-input-number v-model="card.settings.max_output_kb" :min="1" :max="1024" />
          </SettingRow>
        </SettingsCard>

        <SettingsCard :title="t('settings.runtimeLogTitle')" :sub="t('settings.runtimeLogSub')">
          <SettingRow :title="t('settings.runtimeLogEnabled')">
            <el-switch v-model="runtime.log_system.enabled" />
          </SettingRow>
          <SettingRow :title="t('settings.runtimeLogLevel')">
            <el-select v-model="runtime.log_system.level" style="width: 180px">
              <el-option label="debug" value="debug" />
              <el-option label="info" value="info" />
              <el-option label="warn" value="warn" />
              <el-option label="error" value="error" />
            </el-select>
          </SettingRow>
          <SettingRow :title="t('settings.runtimeLogAccess')">
            <el-switch v-model="runtime.log_system.access" />
          </SettingRow>
          <SettingRow :title="t('settings.runtimeLogRetention')">
            <el-input-number v-model="runtime.log_system.retention_days" :min="1" :max="365" />
          </SettingRow>
          <SettingRow :title="t('settings.runtimeLogMaxRows')">
            <el-input-number v-model="runtime.log_system.max_rows" :min="100" :max="1000000" :step="1000" />
          </SettingRow>
        </SettingsCard>
      </div>

      <SettingsCard class="runtime-grid__limits" :title="t('settings.runtimeRateLimitTitle')" :sub="t('settings.runtimeRateLimitSub')">
        <SettingRow :title="t('settings.runtimeMaxKeys')">
          <el-input-number v-model="runtime.rate_limit.max_keys" :min="1" :max="1000000" :step="1000" />
        </SettingRow>
        <div class="rule-head">
          <span>{{ t('settings.runtimeRule') }}</span>
          <span>{{ t('settings.runtimeMax') }}</span>
          <span>{{ t('settings.runtimeWindow') }}</span>
        </div>
        <div v-for="[name, rule] in ruleEntries" :key="name" class="rule-row">
          <span class="mono rule-name">{{ name }}</span>
          <el-input-number v-model="rule.max" :min="0" :max="1000000" />
          <el-input-number v-model="rule.window_seconds" :min="0" :max="604800" />
        </div>
      </SettingsCard>
    </div>

    <div class="runtime-actions">
      <el-button type="primary" :loading="saving" :disabled="!runtime" @click="save">
        {{ t('settings.runtimeConfigSave') }}
      </el-button>
    </div>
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
import { apiErrorMessage } from '../../utils'

interface RateLimitRule {
  max: number
  window_seconds: number
}

interface RateLimitSettings {
  max_keys: number
  rules: Record<string, RateLimitRule>
}

interface PluginSettings {
  enabled: boolean
  dir: string
  sandbox: string
  memory_limit_mb: number
  timeout_seconds: number
  max_output_kb: number
}

interface LogSystemSettings {
  enabled: boolean
  level: string
  access: boolean
  retention_days: number
  max_rows: number
}

interface RuntimeConfig {
  session_persistence: boolean
  rate_limit: RateLimitSettings
  plugins: PluginSettings
  deploy_plugins: PluginSettings
  notify_plugins: PluginSettings
  log_system: LogSystemSettings
}

interface RuntimeConfigResponse {
  config: RuntimeConfig
}

const { t } = useI18n()

const runtime = ref<RuntimeConfig | null>(null)
const loading = ref(false)
const saving = ref(false)
const restartRequired = ref(false)

const ruleEntries = computed<Array<[string, RateLimitRule]>>(() => {
  const rules = runtime.value?.rate_limit.rules || {}
  return Object.entries(rules).sort(([a], [b]) => a.localeCompare(b))
})

const pluginCards = computed(() => {
  if (!runtime.value) return []
  return [
    { key: 'plugins', label: t('settings.runtimeDNS'), settings: runtime.value.plugins },
    { key: 'deploy_plugins', label: t('settings.runtimeDeploy'), settings: runtime.value.deploy_plugins },
    { key: 'notify_plugins', label: t('settings.runtimeNotify'), settings: runtime.value.notify_plugins }
  ]
})

async function reload(): Promise<void> {
  loading.value = true
  try {
    const data = await api.get<RuntimeConfigResponse>('/settings/config')
    runtime.value = data?.config || null
    restartRequired.value = false
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    loading.value = false
  }
}

async function save(): Promise<void> {
  if (!runtime.value) return
  saving.value = true
  try {
    const data = await api.put<{ restart_required?: boolean; config?: RuntimeConfig }>('/settings/config', runtime.value)
    if (data === null) return
    if (data?.config) runtime.value = data.config
    restartRequired.value = !!data?.restart_required
    ElMessage.success(t('settings.runtimeConfigSaved'))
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
.runtime-alert {
  margin-bottom: 16px;
}

/* 主设置卡片与限流规则分两列：限流列表很长，单独占一列，
   避免和很短的卡片同一行时把整行撑高、留下大片空白。 */
.runtime-grid {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 16px;
  align-items: start;
}

.runtime-grid__main {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 16px;
}

@media (min-width: 1160px) {
  .runtime-grid {
    /* 限流规则需要更宽的列给规则名和两个数字输入框；
       只有内容区足够宽时才分两列，避免窄屏两列挤压规则名。 */
    grid-template-columns: minmax(0, 0.85fr) minmax(0, 1.15fr);
  }
}

.runtime-actions {
  display: flex;
  justify-content: flex-end;
  margin-top: 16px;
}

.rule-head,
.rule-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 140px 140px;
  gap: 10px;
  align-items: center;
  padding: 8px 0;
  font-size: 12px;
  color: var(--kp-muted);
}

.rule-head {
  border-bottom: 1px dashed var(--kp-border);
  font-weight: 600;
}

.rule-row + .rule-row {
  border-top: 1px dashed var(--kp-border);
}

.rule-name {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
