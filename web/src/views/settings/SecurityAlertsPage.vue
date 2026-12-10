<template>
  <div>
    <div class="page-head">
      <div><h1>{{ t('settings.title') }}</h1></div>
      <div class="page-actions">
        <el-button :icon="Refresh" circle :loading="loading" @click="reload" />
      </div>
    </div>

    <SettingsCard :title="t('notifications.securityTitle')">
      <el-form :model="security" label-position="top" class="settings-form">
        <el-form-item :label="t('notifications.securityEnabled')">
          <div class="flex gap-10" style="height: 32px">
            <el-switch v-model="security.enabled" />
          </div>
        </el-form-item>
        <el-form-item :label="t('notifications.securityLogin')">
          <el-radio-group v-model="security.login">
            <el-radio-button value="off">{{ t('notifications.securityLoginOff') }}</el-radio-button>
            <el-radio-button value="new">{{ t('notifications.securityLoginNew') }}</el-radio-button>
            <el-radio-button value="always">{{ t('notifications.securityLoginAlways') }}</el-radio-button>
          </el-radio-group>
          <div class="form-help">{{ t('notifications.securityLoginHint') }}</div>
        </el-form-item>
        <div class="grid grid-3" style="gap: 0 18px">
          <el-form-item :label="t('notifications.securityNewDeviceDays')">
            <el-input-number v-model="security.new_device_days" :min="1" :max="365" style="width: 100%" />
          </el-form-item>
          <el-form-item :label="t('notifications.securityFailedLogin')">
            <div class="flex gap-10" style="height: 32px">
              <el-switch v-model="security.failed_login" />
            </div>
          </el-form-item>
          <el-form-item :label="t('notifications.securityFailedThreshold')">
            <el-input-number
              v-model="security.failed_threshold"
              :min="1"
              :max="100"
              :disabled="!security.failed_login"
              style="width: 100%"
            />
          </el-form-item>
          <el-form-item :label="t('notifications.securityFailedWindow')">
            <el-input-number
              v-model="security.failed_window"
              :min="60"
              :max="86400"
              :step="60"
              :disabled="!security.failed_login"
              style="width: 100%"
            />
          </el-form-item>
          <el-form-item :label="t('notifications.securityMaxPerHour')">
            <el-input-number v-model="security.max_per_hour" :min="1" :max="1000" style="width: 100%" />
            <div class="form-help">{{ t('notifications.securityMaxPerHourHint') }}</div>
          </el-form-item>
        </div>
        <el-form-item :label="t('notifications.securityChannels')">
          <el-select v-model="security.channels" multiple style="width: 100%">
            <el-option
              v-for="item in securityChannelOptions"
              :key="item.value"
              :value="item.value"
              :label="item.label"
            />
          </el-select>
          <div class="form-help">{{ t('notifications.securityChannelsHint') }}</div>
        </el-form-item>
        <el-form-item :label="t('notifications.securityEvents')">
          <el-checkbox-group v-model="security.events" class="security-events">
            <el-checkbox v-for="item in securityEventOptions" :key="item.value" :value="item.value">
              {{ t(item.labelKey) }}
            </el-checkbox>
          </el-checkbox-group>
          <div class="form-help">{{ t('notifications.securityEventsHint') }}</div>
        </el-form-item>
        <div class="grid grid-2" style="gap: 0 18px">
          <el-form-item :label="t('notifications.securityTo')">
            <el-input v-model="security.to" :placeholder="t('notifications.securityToPlaceholder')" />
            <div class="form-help">{{ t('notifications.securityToHint') }}</div>
          </el-form-item>
          <el-form-item :label="t('notifications.securityRetention')">
            <el-input-number v-model="security.retention_days" :min="7" :max="365" style="width: 100%" />
          </el-form-item>
        </div>
        <el-alert
          v-if="!security.channels.length"
          :title="t('notifications.securityNoChannel')"
          type="warning"
          :closable="false"
          style="margin-bottom: 14px"
        />
        <el-alert
          v-else-if="security.channels.includes('mail') && !settings?.smtp_host"
          :title="t('notifications.securityNoSmtp')"
          type="warning"
          :closable="false"
          style="margin-bottom: 14px"
        />
        <el-alert
          v-else-if="security.last_error"
          :title="t('notifications.securityLastError', { error: security.last_error })"
          type="error"
          :closable="false"
          style="margin-bottom: 14px"
        />
        <el-alert
          v-else-if="security.last_delivered_at"
          :title="t('notifications.securityLastDelivered', { time: formatDate(security.last_delivered_at) })"
          type="success"
          :closable="false"
          style="margin-bottom: 14px"
        />
      </el-form>

      <template #footer>
        <div class="footer-actions">
          <el-button type="primary" :loading="savingSecurity" @click="saveSecurity">
            {{ t('notifications.securitySave') }}
          </el-button>
          <el-button :loading="testingSecurity" @click="sendSecurityTest">
            {{ t('notifications.securitySendTest') }}
          </el-button>
          <el-button @click="openSecurityEvents">{{ t('notifications.securityEventsOpen') }}</el-button>
          <span class="muted test-hint">{{ t('notifications.securityHint') }}</span>
        </div>
      </template>
    </SettingsCard>

    <!-- 最近安全事件 -->
    <el-dialog
      v-model="securityEventsVisible"
      :title="t('notifications.securityEventsTitle')"
      width="min(1040px, 94vw)"
      top="6vh"
    >
      <div class="security-events-toolbar">
        <el-button :icon="Refresh" circle :loading="securityEventsLoading" @click="loadSecurityEvents" />
        <el-button text @click="exportSecurityEvents">{{ t('notifications.securityEventsExport') }}</el-button>
      </div>
      <el-table :data="securityEvents" v-loading="securityEventsLoading" max-height="520" size="small">
        <el-table-column :label="t('notifications.securityEventsTime')" width="150">
          <template #default="{ row }">{{ formatDate(row.created_at) }}</template>
        </el-table-column>
        <el-table-column :label="t('notifications.securityEventsKind')" min-width="150">
          <template #default="{ row }">{{ securityEventLabel(row.kind) }}</template>
        </el-table-column>
        <el-table-column :label="t('notifications.securityEventsStatus')" width="120">
          <template #default="{ row }">
            <el-tag :type="securityEventStatus(row).type" size="small">
              {{ securityEventStatus(row).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column :label="t('notifications.securityEventsTargets')" min-width="240">
          <template #default="{ row }">
            <div v-for="target in securityEventTargets(row)" :key="target.key" class="security-target">
              <span class="mono">{{ target.label }}</span>
              <span class="muted">{{ target.state }}</span>
            </div>
            <span v-if="!securityEventTargets(row).length" class="muted">{{ t('common.none') }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('notifications.securityEventsError')" min-width="200">
          <template #default="{ row }">
            <span v-if="row.last_error" class="security-error">{{ row.last_error }}</span>
            <span v-else class="muted">{{ t('common.none') }}</span>
          </template>
        </el-table-column>
      </el-table>
      <template #footer>
        <el-button @click="securityEventsVisible = false">{{ t('common.close') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import SettingsCard from '../../components/settings/SettingsCard.vue'
import { api } from '../../api'
import { notifyChannelLabelKey } from '../../notifyChannels'
import { loadSettings, state } from '../../store'
import { apiErrorMessage, formatDate } from '../../utils'
import type { MessageResult, SecurityEventView, Settings as AppSettings } from '../../types'

const securityEventOptions = [
  { value: 'credential.password.changed', labelKey: 'notifications.securityEventPassword' },
  { value: 'credential.email.changed', labelKey: 'notifications.securityEventEmail' },
  { value: 'credential.totp.enabled', labelKey: 'notifications.securityEventTOTPEnabled' },
  { value: 'credential.totp.disabled', labelKey: 'notifications.securityEventTOTPDisabled' },
  { value: 'credential.passkey.added', labelKey: 'notifications.securityEventPasskeyAdded' },
  { value: 'credential.passkey.deleted', labelKey: 'notifications.securityEventPasskeyDeleted' },
  { value: 'credential.recovery.reset', labelKey: 'notifications.securityEventReset' },
  { value: 'settings.notify.changed', labelKey: 'notifications.securityEventNotify' }
]

const defaultSecurityEvents = securityEventOptions.map((item) => item.value)

const { t } = useI18n()

const settings = ref<AppSettings | null>(null)
const loading = ref(false)
const savingSecurity = ref(false)
const testingSecurity = ref(false)
const securityEventsVisible = ref(false)
const securityEventsLoading = ref(false)
const securityEvents = ref<SecurityEventView[]>([])
const security = reactive({
  enabled: true,
  events: [...defaultSecurityEvents] as string[],
  to: '',
  retention_days: 90,
  login: 'new' as 'off' | 'new' | 'always',
  failed_login: true,
  failed_threshold: 5,
  failed_window: 600,
  new_device_days: 30,
  channels: ['mail'] as string[],
  max_per_hour: 10,
  last_error: '',
  last_delivered_at: '' as string | null
})

const securityChannelOptions = computed(() => {
  const options = [{ value: 'mail', label: t('notifications.channelMail') }]
  for (const def of settings.value?.notify_channel_defs || []) {
    if (def.id === 'mail') continue
    const labelKey = notifyChannelLabelKey(def.id)
    options.push({
      value: def.id,
      label: def.name || (labelKey ? t(labelKey) : def.id)
    })
  }
  return options
})

const securityEventLabelKeys: Record<string, string> = {}
for (const item of securityEventOptions) {
  securityEventLabelKeys[item.value] = item.labelKey
}
securityEventLabelKeys['login.password'] = 'notifications.securityEventLoginPassword'
securityEventLabelKeys['login.passkey'] = 'notifications.securityEventLoginPasskey'
securityEventLabelKeys['login.failed'] = 'notifications.securityEventLoginFailed'
securityEventLabelKeys['security.test'] = 'notifications.securityEventTest'
securityEventLabelKeys['security.digest'] = 'notifications.securityEventDigest'

function securityEventLabel(kind: string): string {
  const key = securityEventLabelKeys[kind]
  return key ? t(key) : kind
}

function securityEventStatus(event: SecurityEventView): { label: string; type: 'success' | 'danger' | 'warning' | 'info' } {
  // 后端按逐目标 deliveries 计算状态；这里保留旧字段兜底，兼容缓存的旧响应。
  switch (event.status) {
    case 'recorded':
      return { label: t('notifications.securityEventRecorded'), type: 'info' }
    case 'delivered':
      return { label: t('notifications.securityEventDelivered'), type: 'success' }
    case 'failed':
      return { label: t('notifications.securityEventFailed'), type: 'danger' }
    case 'retrying':
      return { label: t('notifications.securityEventRetrying'), type: 'warning' }
    case 'pending':
      return { label: t('notifications.securityEventPending'), type: 'warning' }
  }
  if (!event.notify) {
    return { label: t('notifications.securityEventRecorded'), type: 'info' }
  }
  if (event.delivered_at) {
    return { label: t('notifications.securityEventDelivered'), type: 'success' }
  }
  if (event.last_error) {
    return { label: t('notifications.securityEventFailed'), type: 'danger' }
  }
  return { label: t('notifications.securityEventPending'), type: 'warning' }
}

function securityTargetState(state?: string): string {
  switch (state) {
    case 'sent':
      return t('notifications.securityEventSent')
    case 'failed':
      return t('notifications.securityEventTargetFailed')
    case 'skipped':
      return t('notifications.securityEventSkipped')
    default:
      return t('notifications.securityEventPending')
  }
}

function securityEventTargets(event: SecurityEventView): Array<{ key: string; label: string; state: string }> {
  if (!event.notify) return []
  const targets: Array<{ key: string; label: string; state: string }> = []
  for (const recipient of event.recipients || []) {
    const key = `mail:${recipient.toLowerCase()}`
    targets.push({ key, label: recipient, state: securityTargetState(event.deliveries?.[key]) })
  }
  for (const channel of event.channels || []) {
    if (channel === 'mail') continue
    const key = `channel:${channel.toLowerCase()}`
    const label = securityChannelOptions.value.find((item) => item.value === channel)?.label || channel
    targets.push({ key, label, state: securityTargetState(event.deliveries?.[key]) })
  }
  return targets
}

async function loadSecurityEvents(): Promise<void> {
  securityEventsLoading.value = true
  try {
    const data = await api.get<{ events: SecurityEventView[] }>('/security/events?limit=30')
    securityEvents.value = data?.events || []
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    securityEventsLoading.value = false
  }
}

function openSecurityEvents(): void {
  securityEventsVisible.value = true
  void loadSecurityEvents()
}

function exportSecurityEvents(): void {
  const blob = new Blob([JSON.stringify(securityEvents.value, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = `lactssl-security-events-${new Date().toISOString().slice(0, 10)}.json`
  link.click()
  URL.revokeObjectURL(url)
}

// 只 hydration 安全提醒相关字段，避免把其他设置页的数据带入本页。
function applySecurity(data: AppSettings): void {
  settings.value = data
  const policy = data.security_notify
  Object.assign(security, {
    enabled: policy?.enabled !== false,
    events: Array.isArray(policy?.events) ? [...policy.events] : [...defaultSecurityEvents],
    // 默认引用系统账户邮箱填写；用户保存后即成为独立的收件人配置。
    to: (policy?.to || '').trim() || state.user?.email || '',
    retention_days: policy?.retention_days || 90,
    login: policy?.login === 'off' || policy?.login === 'always' ? policy.login : 'new',
    failed_login: policy?.failed_login !== false,
    failed_threshold: policy?.failed_threshold || 5,
    failed_window: policy?.failed_window || 600,
    new_device_days: policy?.new_device_days || 30,
    channels: Array.isArray(policy?.channels) && policy.channels.length ? [...policy.channels] : ['mail'],
    max_per_hour: policy?.max_per_hour || 10,
    last_error: policy?.last_error || '',
    last_delivered_at: policy?.last_delivered_at || null
  })
}

async function loadPage(force: boolean): Promise<void> {
  loading.value = force
  try {
    applySecurity(await loadSettings(force))
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    loading.value = false
  }
}

async function reload(): Promise<void> {
  await loadPage(true)
}

async function saveSecurity(): Promise<void> {
  savingSecurity.value = true
  try {
    const saved = await api.put('/settings', {
      security_notify: {
        enabled: security.enabled,
        events: [...security.events],
        to: security.to,
        retention_days: security.retention_days,
        login: security.login,
        failed_login: security.failed_login,
        failed_threshold: security.failed_threshold,
        failed_window: security.failed_window,
        new_device_days: security.new_device_days,
        channels: [...security.channels],
        max_per_hour: security.max_per_hour
      }
    })
    if (saved === null) return
    ElMessage.success(t('notifications.securitySaved'))
    applySecurity(await loadSettings(true))
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    savingSecurity.value = false
  }
}

async function sendSecurityTest(): Promise<void> {
  if (testingSecurity.value) return
  testingSecurity.value = true
  try {
    const data = await api.post<MessageResult>('/settings/test-security-notify', {
      channels: [...security.channels],
      to: security.to
    })
    if (data === null) return
    ElMessage.success(data.message || t('notifications.securityTestQueued'))
    applySecurity(await loadSettings(true))
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    testingSecurity.value = false
  }
}

onMounted(() => {
  void loadPage(false)
})
</script>

<style scoped>
.test-hint {
  font-size: 12px;
}

/* 安全提醒表单：避免首个 label 贴住卡片标题 */
.settings-form {
  padding-top: 6px;
}

.security-events {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
  gap: 6px 18px;
  width: 100%;
}

.security-events-toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  margin-bottom: 10px;
}

.security-target {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 12px;
  line-height: 1.6;
}

.security-error {
  color: var(--el-color-danger);
  word-break: break-all;
  font-size: 12px;
}
</style>
