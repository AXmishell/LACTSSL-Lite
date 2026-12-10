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

    <SettingsCard :title="t('settings.clientIPTitle')" :sub="t('settings.clientIPSub')">
      <SettingRow
        :title="t('settings.clientIPPreferenceLabel')"
        :hint="t('settings.clientIPPreferenceHint')"
        stacked
      >
        <el-select
          v-model="clientIPPreference"
          style="width: 100%"
          :aria-label="t('settings.clientIPPreferenceLabel')"
          :placeholder="t('settings.clientIPPreferencePlaceholder')"
        >
          <el-option :value="'auto'" :label="t('settings.clientIPAuto')" />
          <el-option
            v-for="(item, index) in clientIPCandidates"
            :key="item.source"
            :value="item.source"
            :label="clientIPOptionLabel(item, index)"
          />
        </el-select>
      </SettingRow>

      <SettingRow :title="t('settings.clientIPTrustedHopsLabel')" :hint="t('settings.clientIPTrustedHopsHint')">
        <el-input-number v-model="clientIPTrustedHops" :min="0" :max="32" :step="1" />
      </SettingRow>

      <div class="ip-chain">
        <div class="ip-chain__title">{{ t('settings.clientIPChainTitle') }}</div>
        <div class="ip-chain__hint">{{ t('settings.clientIPChainHint') }}</div>
        <div v-if="clientIPChain.length" class="ip-chain__list">
          <div
            v-for="hop in clientIPChain"
            :key="hop.index"
            class="ip-chain__row"
            :class="{
              'is-trusted': clientIPChainState(hop) === 'trusted',
              'is-selected': clientIPChainState(hop) === 'selected',
              'is-untrusted': clientIPChainState(hop) === 'untrusted',
              'is-invalid': !hop.valid
            }"
          >
            <span class="ip-chain__index">{{ hop.index }}</span>
            <span class="ip-chain__ip mono">{{ hop.ip || t('settings.clientIPChainInvalid') }}</span>
            <span class="ip-chain__source">{{ clientIPChainSourceText(hop.source) }}</span>
            <span class="ip-chain__badge">{{ clientIPChainBadge(hop) }}</span>
          </div>
        </div>
        <div v-else class="muted">{{ t('settings.clientIPChainEmpty') }}</div>
        <div class="ip-chain__preview">
          {{ t('settings.clientIPChainPreview', { ip: clientIPChainPreviewIP || t('common.none') }) }}
        </div>
        <el-alert
          v-if="clientIPChainOutOfRange"
          :title="t('settings.clientIPChainOutOfRange')"
          type="warning"
          :closable="false"
          show-icon
        />
        <div v-if="clientIPChainWarningTexts.length" class="ip-chain__warnings">
          {{ t('settings.clientIPChainWarnings', { warnings: clientIPChainWarningTexts.join('；') }) }}
        </div>
        <div v-if="clientIPChainNoHeaders" class="ip-chain__warnings">
          {{ t('settings.clientIPChainNoHeaders') }}
        </div>
        <div
          v-else-if="clientIPActualSource && clientIPActualSource !== 'x-forwarded-for'"
          class="ip-chain__warnings"
        >
          {{ t('settings.clientIPChainSourceNotXFF', { source: clientIPSourceText }) }}
        </div>
        <div class="ip-chain__warning">{{ t('settings.clientIPChainWarning') }}</div>
      </div>

      <div class="ip-source-help">
        <div>{{ t('settings.clientIPHelpIntro') }}</div>
        <div>X_FORWARDED_FOR: {{ t('settings.clientIPHelpXForwardedFor') }}</div>
        <div>X_REAL_IP: {{ t('settings.clientIPHelpXRealIP') }}</div>
        <div>REMOTE_ADDR: {{ t('settings.clientIPHelpRemote') }}</div>
        <div class="ip-source-help-emphasis">{{ t('settings.clientIPHelpChoose') }}</div>
      </div>
      <div class="form-help">{{ t('settings.clientIPChangeWarning') }}</div>

      <template #footer>
        <span class="muted" style="align-self: center; font-size: 12px">
          {{ t('settings.clientIPCurrent', { ip: settings?.client_ip || t('common.none'), source: clientIPSourceText }) }}
        </span>
        <el-button type="primary" :loading="savingClientIP" @click="saveClientIPSettings">
          {{ t('settings.clientIPSave') }}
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
import type { ClientIPCandidate, ClientIPChainHop, Settings as AppSettings } from '../../types'

const { t } = useI18n()

const settings = ref<AppSettings | null>(null)
const loading = ref(false)
const savingClientIP = ref(false)
const clientIPPreference = ref<'auto' | 'x-forwarded-for' | 'x-real-ip' | 'remote'>('auto')
const clientIPTrustedHops = ref(1)
const clientIPCandidates = computed<ClientIPCandidate[]>(() => settings.value?.client_ip_candidates || [])
const clientIPChain = computed<ClientIPChainHop[]>(() => settings.value?.client_ip_chain || [])
const clientIPActualSource = computed(() => (settings.value?.client_ip_source || '').trim())
const clientIPChainHasHeaders = computed(() => clientIPChain.value.length > 1)
const clientIPChainNoHeaders = computed(() => clientIPChain.value.length <= 1)
const clientIPChainPreviewIP = computed(() => {
  if (clientIPChainNoHeaders.value) {
    // 没有 X-Forwarded-For 时解析器会回退到 TCP 对端，预览也显示实际回退结果。
    return clientIPActualSource.value === 'remote' ? clientIPChain.value[0]?.ip || '' : ''
  }
  const hop = clientIPChain.value[clientIPTrustedHops.value]
  return hop?.ip || ''
})
const clientIPChainOutOfRange = computed(
  () => clientIPChainHasHeaders.value && clientIPTrustedHops.value >= clientIPChain.value.length
)
const clientIPChainWarnings = computed(() => settings.value?.client_ip_warnings || [])

function normalizeClientIPTrustedHops(value: unknown): number {
  const parsed = Number(value)
  if (!Number.isFinite(parsed)) return 1
  return Math.min(32, Math.max(0, Math.trunc(parsed)))
}

const clientIPChainWarningTexts = computed(() =>
  clientIPChainWarnings.value
    .filter((code) => !(clientIPChainNoHeaders.value && code === 'headers_unusable'))
    .map(clientIPWarningText)
)

// 客户端 IP 来源由反向代理请求头决定，这里只做展示映射。
const clientIPSourceText = computed(() => {
  const source = (settings.value?.client_ip_source || '').trim()
  switch (source.toLowerCase()) {
    case 'remote':
      return t('settings.clientIPSourceRemote')
    case 'x-forwarded-for':
      return t('settings.clientIPSourceXForwardedFor')
    case 'x-real-ip':
      return t('settings.clientIPSourceXRealIP')
    default:
      return source || t('settings.clientIPSourceUnknown')
  }
})

// 候选来源使用截图中的大写风格，例如 0_X_FORWARDED_FOR - 1.2.3.4。
const clientIPSourceNames: Record<string, string> = {
  'x-forwarded-for': 'X_FORWARDED_FOR',
  'x-real-ip': 'X_REAL_IP',
  remote: 'REMOTE_ADDR'
}

function clientIPOptionLabel(item: ClientIPCandidate, index: number): string {
  const name = clientIPSourceNames[item.source] || item.source
  const ip = item.ip || t('settings.clientIPNotDetected')
  return `${index}_${name} - ${ip}`
}

function clientIPChainSourceText(source: string): string {
  switch (source) {
    case 'remote':
      return t('settings.clientIPChainSourceRemote')
    case 'x-forwarded-for':
      return t('settings.clientIPChainSourceXForwardedFor')
    case 'x-real-ip':
      return t('settings.clientIPChainSourceXRealIP')
    default:
      return source
  }
}

// 链路只有 TCP 对端时（没有 X-Forwarded-For），不要把对端误标成“可信代理”；
// 实际使用 remote 来源时它才是客户端，使用 X-Real-IP 时链路仅作参考。
function clientIPChainState(hop: ClientIPChainHop): 'trusted' | 'selected' | 'untrusted' {
  if (clientIPChainNoHeaders.value) {
    return clientIPActualSource.value === 'remote' && hop.index === 0 ? 'selected' : 'untrusted'
  }
  if (clientIPChainOutOfRange.value) return 'untrusted'
  if (hop.index < clientIPTrustedHops.value) return 'trusted'
  if (hop.index === clientIPTrustedHops.value) return 'selected'
  return 'untrusted'
}

function clientIPChainBadge(hop: ClientIPChainHop): string {
  switch (clientIPChainState(hop)) {
    case 'trusted':
      return t('settings.clientIPChainTrusted')
    case 'selected':
      return t('settings.clientIPChainSelected')
    default:
      return t('settings.clientIPChainUntrusted')
  }
}

function clientIPWarningText(code: string): string {
  switch (code) {
    case 'trusted_hops_out_of_range':
      return t('settings.clientIPChainOutOfRange')
    case 'trusted_hop_unusable':
      return t('settings.clientIPWarningTrustedHopUnusable')
    case 'x_forwarded_for_too_large':
      return t('settings.clientIPWarningXFFTooLarge')
    case 'x_forwarded_for_unusable':
      return t('settings.clientIPWarningXFFUnusable')
    case 'x_real_ip_too_large':
      return t('settings.clientIPWarningXRealIPTooLarge')
    case 'x_real_ip_unusable':
      return t('settings.clientIPWarningXRealIPUnusable')
    case 'headers_unusable':
      return t('settings.clientIPWarningHeadersUnusable')
    case 'invalid_remote_addr':
      return t('settings.clientIPWarningInvalidRemote')
    default:
      return code
  }
}

function applySettings(data: AppSettings): void {
  settings.value = data

  const preference = data.client_ip_preference
  clientIPPreference.value =
    preference === 'x-forwarded-for' || preference === 'x-real-ip' || preference === 'remote' ? preference : 'auto'
  clientIPTrustedHops.value = normalizeClientIPTrustedHops(data.client_ip_trusted_hops ?? 1)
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

async function saveClientIPSettings(): Promise<void> {
  savingClientIP.value = true
  const trustedHops = normalizeClientIPTrustedHops(clientIPTrustedHops.value)
  clientIPTrustedHops.value = trustedHops
  try {
    await api.put('/settings', {
      client_ip_preference: clientIPPreference.value,
      client_ip_trusted_hops: trustedHops
    })
    ElMessage.success(t('settings.clientIPSaved'))
    applySettings(await loadSettings(true))
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    savingClientIP.value = false
  }
}

onMounted(() => {
  void load(false)
})
</script>

<style scoped>
.ip-source-help {
  margin-top: 12px;
  padding: 10px 14px;
  border-radius: 8px;
  background: #f7f8fa;
  color: #475569;
  font-size: 12px;
  line-height: 1.8;
}
.ip-source-help-emphasis {
  font-weight: 600;
  color: #0f172a;
}
.ip-chain {
  margin-top: 12px;
  padding: 12px 14px;
  border-radius: 8px;
  background: #f7f8fa;
  color: #475569;
  font-size: 12px;
  line-height: 1.8;
}
.ip-chain__title {
  font-weight: 600;
  color: #0f172a;
  margin-bottom: 4px;
}
.ip-chain__hint {
  color: #64748b;
  margin-bottom: 8px;
}
.ip-chain__list {
  display: flex;
  flex-direction: column;
}
.ip-chain__row {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 6px 0;
  border-bottom: 1px dashed #e2e8f0;
}
.ip-chain__row:last-child {
  border-bottom: none;
}
.ip-chain__index {
  width: 24px;
  color: #64748b;
}
.ip-chain__ip {
  flex: 1;
  min-width: 0;
  overflow-wrap: anywhere;
}
.ip-chain__source {
  color: #64748b;
}
.ip-chain__badge {
  padding: 1px 8px;
  border-radius: 999px;
  white-space: nowrap;
  font-size: 11px;
}
.ip-chain__row.is-trusted .ip-chain__badge {
  background: #ecfdf5;
  color: #047857;
}
.ip-chain__row.is-selected .ip-chain__badge {
  background: #eff6ff;
  color: #1d4ed8;
  font-weight: 600;
}
.ip-chain__row.is-untrusted .ip-chain__badge {
  background: #f8fafc;
  color: #64748b;
}
.ip-chain__row.is-invalid .ip-chain__ip {
  color: #dc2626;
}
.ip-chain__preview {
  margin-top: 10px;
  font-weight: 600;
  color: #0f172a;
}
.ip-chain__warning,
.ip-chain__warnings {
  margin-top: 8px;
  color: #b45309;
  font-size: 12px;
  line-height: 1.7;
}
</style>
