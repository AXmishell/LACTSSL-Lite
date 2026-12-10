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

    <SettingsCard :title="t('settings.panelTLSTitle')" :sub="t('settings.panelTLSSub')">
      <template #status>
        <span class="tag-soft" :class="panelTLS?.active || panelTLS?.config_file_tls ? 'tag-green' : 'tag-gray'">
          {{ panelTLS?.active || panelTLS?.config_file_tls ? t('settings.panelTLSActive') : t('settings.panelTLSInactive') }}
        </span>
      </template>

      <el-alert
        v-if="panelTLS?.config_file_tls"
        :title="t('settings.panelTLSConfigFileTitle')"
        :description="t('settings.panelTLSConfigFileDesc')"
        type="info"
        :closable="false"
        show-icon
      />
      <el-alert
        v-else-if="panelTLSError"
        :title="panelTLSError"
        type="error"
        :closable="false"
        show-icon
      />

      <template v-else>
        <el-skeleton v-if="!panelTLS" :rows="6" animated />
        <template v-else>
          <el-alert
            v-if="panelTLSInsecure"
            :title="t('settings.panelTLSInsecureTitle')"
            :description="t('settings.panelTLSInsecureDesc')"
            type="warning"
            :closable="false"
            show-icon
            class="panel-tls-alert"
          />
          <SettingRow :title="t('settings.panelTLSEnabled')" :hint="t('settings.panelTLSEnabledHint')">
            <el-switch
              v-model="panelTLSForm.enabled"
              :loading="panelTLSSaving"
              @change="onPanelTLSEnabledChange"
            />
          </SettingRow>

          <div class="cert-summary">
            <div class="cert-summary-head">
              <span class="cert-summary-title">{{ t('settings.panelTLSCurrent') }}</span>
              <div v-if="panelTLS?.certificate" class="cert-summary-tags">
                <span v-if="panelTLS?.source === 'manual'" class="tag-soft tag-blue">
                  {{ t('settings.panelTLSSourceManual') }}
                </span>
                <span v-else-if="panelTLS?.source === 'acme'" class="tag-soft tag-blue">
                  {{ t('settings.panelTLSSourceACME') }}
                </span>
                <span class="tag-soft" :class="panelTLSHealth.tag">{{ panelTLSHealth.text }}</span>
              </div>
            </div>
            <div v-if="panelTLS?.certificate" class="cert-grid">
              <div class="cert-field">
                <span class="cert-label">{{ t('settings.panelTLSSubject') }}</span>
                <span class="cert-value">{{ panelTLS.certificate.subject }}</span>
              </div>
              <div class="cert-field">
                <span class="cert-label">{{ t('settings.panelTLSIssuer') }}</span>
                <span class="cert-value">{{ panelTLS.certificate.issuer }}</span>
              </div>
              <div class="cert-field">
                <span class="cert-label">{{ t('settings.panelTLSNotAfter') }}</span>
                <span class="cert-value">{{ formatDate(panelTLS.certificate.not_after) }}</span>
              </div>
              <div class="cert-field">
                <span class="cert-label">{{ t('settings.panelTLSSerial') }}</span>
                <div class="cert-value cert-serial">
                  <span class="mono" :title="panelTLS.certificate.serial">{{ panelTLS.certificate.serial }}</span>
                  <el-button text size="small" @click="copyPanelTLSSerial">{{ t('common.copy') }}</el-button>
                </div>
              </div>
            </div>
            <div v-else class="muted">{{ t('settings.panelTLSNoCert') }}</div>
          </div>

          <div class="settings-section">
            <div class="section-head">
              <h3>{{ t('settings.panelTLSUpdateTitle') }}</h3>
              <div class="sub">{{ t('settings.panelTLSUpdateSub') }}</div>
            </div>
            <el-segmented
              v-model="panelTLSMethod"
              :options="panelTLSMethodOptions"
              block
              class="panel-tls-method"
            />

            <div v-show="panelTLSMethod === 'auto'">
              <el-form label-position="top">
                <el-form-item :label="t('settings.panelTLSDomains')">
                  <el-input v-model="panelTLSForm.domains" :placeholder="t('settings.panelTLSDomainsPlaceholder')" />
                  <div class="form-help">{{ t('settings.panelTLSDomainsHelp') }}</div>
                </el-form-item>
                <div class="grid grid-2">
                  <el-form-item :label="t('settings.panelTLSCA')">
                    <el-select v-model="panelTLSForm.ca" class="panel-tls-select" popper-class="ca-select-popper">
                      <el-option-group :label="t('tasks.publicCA')">
                        <el-option v-for="ca in panelTLSCAs" :key="ca.value" :label="ca.label" :value="ca.value" />
                      </el-option-group>
                      <el-option-group v-if="panelTLSPrivateCAs.length" :label="t('tasks.privateCA')">
                        <el-option
                          v-for="ca in panelTLSPrivateCAs"
                          :key="ca.value"
                          :label="ca.not_for_issuing ? `${ca.label} (${t('privateCA.notForIssuingTag')})` : ca.label"
                          :value="ca.value"
                          :disabled="ca.not_for_issuing"
                        />
                      </el-option-group>
                    </el-select>
                  </el-form-item>
                  <el-form-item :label="t('settings.panelTLSKeyType')">
                    <el-select v-model="panelTLSForm.key_type" class="panel-tls-select">
                      <el-option v-for="item in panelTLSKeyTypes" :key="item.value" :label="item.label" :value="item.value" />
                    </el-select>
                  </el-form-item>
                </div>
                <div v-if="panelTLSIsPrivateCA" class="form-help panel-tls-help">
                  {{ t('settings.panelTLSPrivateCAHelp') }}
                </div>
                <el-form-item v-else>
                  <template #label>
                    <span class="dns-label">
                      {{ t('settings.panelTLSDNSAccount') }}
                      <span class="tag-soft tag-gray">DNS-01</span>
                    </span>
                  </template>
                  <el-select
                    v-model="panelTLSForm.dns_account_id"
                    clearable
                    class="panel-tls-select"
                    :placeholder="t('settings.panelTLSDNSAccountPlaceholder')"
                  >
                    <el-option
                      v-for="account in panelTLSDNSAccounts"
                      :key="account.id"
                      :label="`${account.name} · ${account.provider}`"
                      :value="account.id"
                    />
                  </el-select>
                  <div class="form-help">{{ t('settings.panelTLSDNSAccountHelp') }}</div>
                </el-form-item>
                <div class="renew-row">
                  <div class="renew-item">
                    <span class="renew-label">{{ t('settings.panelTLSAutoRenew') }}</span>
                    <el-switch v-model="panelTLSForm.auto_renew" />
                  </div>
                  <div class="renew-item">
                    <span class="renew-label">{{ t('settings.panelTLSRenewDays') }}</span>
                    <el-input-number
                      v-model="panelTLSForm.renew_days"
                      :min="1"
                      :max="60"
                      :disabled="!panelTLSForm.auto_renew"
                      class="renew-days"
                    />
                  </div>
                </div>
              </el-form>
            </div>

            <div v-show="panelTLSMethod === 'manual'">
              <el-form label-position="top">
                <div class="cert-input-grid">
                  <el-form-item :label="t('settings.panelTLSCertPEM')">
                    <el-input
                      v-model="panelTLSForm.cert_pem"
                      type="textarea"
                      :rows="5"
                      class="pem-input"
                      :placeholder="t('settings.panelTLSCertPEMPlaceholder')"
                    />
                  </el-form-item>
                  <el-form-item :label="t('settings.panelTLSKeyPEM')">
                    <el-input
                      v-model="panelTLSForm.key_pem"
                      type="textarea"
                      :rows="5"
                      class="pem-input"
                      :placeholder="t('settings.panelTLSKeyPEMPlaceholder')"
                    />
                  </el-form-item>
                </div>
              </el-form>
            </div>
          </div>
        </template>
      </template>

      <template v-if="panelTLS && !panelTLS.config_file_tls && !panelTLSError" #footer>
        <div class="panel-tls-footer">
          <div class="footer-actions">
            <span class="muted panel-tls-hint">
              {{ panelTLSMethod === 'auto' ? t('settings.panelTLSIssueHint') : t('settings.panelTLSManualHint') }}
            </span>
            <el-button
              v-if="panelTLSMethod === 'auto'"
              type="primary"
              :loading="panelTLSIssuing"
              :disabled="!panelTLSCAs.length && !panelTLSPrivateCAs.length"
              @click="issuePanelTLS"
            >
              {{ t('settings.panelTLSIssue') }}
            </el-button>
            <el-button v-else type="primary" :loading="panelTLSSaving" @click="savePanelTLSManual">
              {{ t('settings.panelTLSSaveManual') }}
            </el-button>
          </div>
        </div>
      </template>
    </SettingsCard>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { Refresh } from '@element-plus/icons-vue'
import SettingsCard from '../../components/settings/SettingsCard.vue'
import SettingRow from '../../components/settings/SettingRow.vue'
import { api, copyText } from '../../api'
import { loadMeta } from '../../store'
import { formatDate, apiErrorMessage } from '../../utils'
import type { DNSAccount, Meta, PanelTLSStatus } from '../../types'

const { t } = useI18n()

const loading = ref(false)
const meta = ref<Meta | null>(null)
const now = ref(Date.now())
let clockTimer: number | undefined

const panelTLS = ref<PanelTLSStatus | null>(null)
const panelTLSSaving = ref(false)
const panelTLSIssuing = ref(false)
const panelTLSError = ref('')
const panelTLSDNSAccounts = ref<DNSAccount[]>([])
const panelTLSForm = reactive({
  enabled: false,
  cert_pem: '',
  key_pem: '',
  domains: '',
  ca: 'letsencrypt',
  key_type: 'ecdsa',
  dns_account_id: 0,
  auto_renew: true,
  renew_days: 30
})

const panelTLSCAs = computed(() => (meta.value?.cas || []).filter((item) => item.value !== 'zotrus'))
const panelTLSPrivateCAs = computed(() => meta.value?.private_cas || [])
const panelTLSIsPrivateCA = computed(() => panelTLSForm.ca.startsWith('private-ca:'))
const panelTLSKeyTypes = computed(() => (meta.value?.key_types || []).filter((item) => item.value !== 'sm2'))
const panelTLSInsecure = computed(() => window.location.protocol !== 'https:')

// 面板证书的更新方式：自动签发或手动填写。切换只改变可见表单，保留已输入内容。
const panelTLSMethod = ref<'auto' | 'manual'>('auto')
const panelTLSMethodOptions = computed(() => [
  { label: t('settings.panelTLSMethodAuto'), value: 'auto' },
  { label: t('settings.panelTLSMethodManual'), value: 'manual' }
])

// 到期健康度依赖 now，时钟每分钟刷新，徽标会随剩余天数自动变化。
const panelTLSHealth = computed<{ tag: string; text: string }>(() => {
  const notAfter = panelTLS.value?.certificate?.not_after
  const expiresAt = notAfter ? new Date(notAfter).getTime() : Number.NaN
  if (Number.isNaN(expiresAt)) {
    return { tag: 'tag-gray', text: t('settings.panelTLSNoCert') }
  }
  const days = Math.floor((expiresAt - now.value) / 86400000)
  if (days < 0) return { tag: 'tag-red', text: t('settings.panelTLSExpired') }
  const tag = days <= 7 ? 'tag-red' : days <= 30 ? 'tag-amber' : 'tag-green'
  return { tag, text: t('settings.panelTLSExpiresIn', { days }) }
})

function applyPanelTLS(data: PanelTLSStatus): void {
  const firstLoad = panelTLS.value === null
  panelTLS.value = data
  panelTLSError.value = ''
  panelTLSForm.enabled = data.enabled
  panelTLSForm.cert_pem = ''
  panelTLSForm.key_pem = ''
  panelTLSForm.domains = Array.isArray(data.acme?.domains) ? data.acme.domains.join(', ') : ''
  panelTLSForm.ca = data.acme?.ca || 'letsencrypt'
  panelTLSForm.key_type = data.acme?.key_type || 'ecdsa'
  panelTLSForm.dns_account_id = data.acme?.dns_account_id || 0
  panelTLSForm.auto_renew = data.acme?.auto_renew !== false
  panelTLSForm.renew_days = data.acme?.renew_days || 30
  // 只在首次加载时按证书来源选择方式，避免保存开关或刷新状态时重置用户的选择。
  if (firstLoad) panelTLSMethod.value = data.source === 'manual' ? 'manual' : 'auto'
}

async function loadPanelTLS(): Promise<void> {
  try {
    applyPanelTLS(await api.get<PanelTLSStatus>('/panel-tls'))
    panelTLSError.value = ''
  } catch (error: unknown) {
    panelTLSError.value = apiErrorMessage(error)
  }
}

async function loadPanelTLSDNSAccounts(): Promise<void> {
  try {
    panelTLSDNSAccounts.value = await api.get<DNSAccount[]>('/dns-accounts')
  } catch {
    // 数据库锁定时凭据接口不可用；面板 TLS 仍可手动填写证书。
    panelTLSDNSAccounts.value = []
  }
}

// panelTLSTargetURL 优先使用证书覆盖的域名，避免用户通过 IP 访问时跳到
// 只包含公网域名的证书上。端口沿用当前管理页面端口。
function panelTLSTargetURL(enable: boolean): string {
  const protocol = enable ? 'https:' : 'http:'
  const names = panelTLS.value?.certificate?.dns_names || []
  const candidate = names.find((name) => name && !name.startsWith('*.')) || window.location.hostname
  const currentPort = window.location.port || (window.location.protocol === 'https:' ? '443' : '80')
  const defaultPort = enable ? '443' : '80'
  const port = currentPort === defaultPort ? '' : `:${currentPort}`
  return `${protocol}//${candidate}${port}${window.location.pathname}${window.location.search}`
}

function notifyPanelTLSRestart(enable: boolean): void {
  const target = panelTLSTargetURL(enable)
  ElMessage.warning(t(enable ? 'settings.panelTLSRestarting' : 'settings.panelTLSDisableRestarting', { url: target }))
  window.setTimeout(() => {
    window.location.replace(target)
  }, 2500)
}

async function onPanelTLSEnabledChange(value: boolean | string | number): Promise<void> {
  const enable = Boolean(value)
  panelTLSSaving.value = true
  try {
    const data = await api.put<PanelTLSStatus>('/panel-tls/enabled', { enabled: enable })
    applyPanelTLS(data)
    if (data.restarting) {
      notifyPanelTLSRestart(enable)
    } else {
      ElMessage.success(enable ? t('settings.panelTLSEnabledMsg') : t('settings.panelTLSDisabledMsg'))
    }
  } catch (error: unknown) {
    panelTLSForm.enabled = !enable
    ElMessage.error(apiErrorMessage(error))
  } finally {
    panelTLSSaving.value = false
  }
}

async function copyPanelTLSSerial(): Promise<void> {
  const serial = panelTLS.value?.certificate?.serial || ''
  if (!serial) return
  if (await copyText(serial)) ElMessage.success(t('common.copied'))
}

async function savePanelTLSManual(): Promise<void> {
  if (!panelTLSForm.cert_pem.trim() || !panelTLSForm.key_pem.trim()) {
    ElMessage.warning(t('settings.panelTLSManualRequired'))
    return
  }
  panelTLSSaving.value = true
  try {
    const data = await api.put<PanelTLSStatus>('/panel-tls/manual', {
      enabled: panelTLSForm.enabled,
      cert_pem: panelTLSForm.cert_pem,
      key_pem: panelTLSForm.key_pem
    })
    applyPanelTLS(data)
    ElMessage.success(t('settings.panelTLSSaved'))
    if (data.restarting) notifyPanelTLSRestart(panelTLSForm.enabled)
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    panelTLSSaving.value = false
  }
}

async function issuePanelTLS(): Promise<void> {
  const domains = panelTLSForm.domains
    .split(/[\s,]+/)
    .map((item) => item.trim())
    .filter(Boolean)
  if (!domains.length) {
    ElMessage.warning(t('settings.panelTLSDomainRequired'))
    return
  }
  panelTLSIssuing.value = true
  try {
    const data = await api.postSlow<PanelTLSStatus>('/panel-tls/acme/issue', {
      domains,
      ca: panelTLSForm.ca,
      key_type: panelTLSForm.key_type,
      dns_account_id: Number(panelTLSForm.dns_account_id) || 0,
      auto_renew: panelTLSForm.auto_renew,
      renew_days: panelTLSForm.renew_days,
      enabled: true
    })
    applyPanelTLS(data)
    ElMessage.success(t('settings.panelTLSIssued'))
    if (data.restarting) notifyPanelTLSRestart(true)
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    panelTLSIssuing.value = false
  }
}

async function reload(): Promise<void> {
  loading.value = true
  try {
    const [metaData] = await Promise.all([loadMeta(true), loadPanelTLS(), loadPanelTLSDNSAccounts()])
    meta.value = metaData
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  clockTimer = window.setInterval(() => {
    now.value = Date.now()
  }, 60000)
  void reload()
})

onUnmounted(() => {
  if (clockTimer !== undefined) window.clearInterval(clockTimer)
})
</script>

<style scoped>
/* ---------- 面板 HTTPS ---------- */
.panel-tls-alert {
  margin-bottom: 14px;
}

.cert-summary {
  margin-top: 16px;
  padding: 14px 16px;
  background: #f8fafc;
  border: 1px solid #eef2f7;
  border-radius: 12px;
}

.cert-summary-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 12px;
}

.cert-summary-title {
  font-size: 13px;
  font-weight: 600;
}

.cert-summary-tags {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.cert-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px 24px;
}

.cert-field {
  display: grid;
  grid-template-columns: 64px minmax(0, 1fr);
  align-items: start;
  gap: 8px;
  font-size: 13px;
  line-height: 1.6;
}

.cert-label {
  color: #94a3b8;
  font-size: 12px;
}

.cert-value {
  min-width: 0;
  color: #0f172a;
  word-break: break-all;
}

.cert-serial {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.cert-serial .mono {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.cert-serial :deep(.el-button) {
  flex: none;
  height: auto;
  padding: 0;
  font-size: 12px;
}

.panel-tls-method {
  margin-bottom: 16px;
}

.panel-tls-help {
  margin-bottom: 18px;
}

.panel-tls-select {
  width: 100%;
}

.dns-label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.renew-row {
  display: flex;
  align-items: center;
  gap: 32px;
  flex-wrap: wrap;
  margin-bottom: 18px;
}

.renew-item {
  display: flex;
  align-items: center;
  gap: 10px;
}

.renew-label {
  font-size: 13px;
  color: #334155;
}

.renew-days {
  width: 120px;
}

.cert-input-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0 18px;
}

.pem-input :deep(.el-textarea__inner) {
  font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace;
  font-size: 12px;
  line-height: 1.6;
}

.panel-tls-footer {
  width: 100%;
}

.panel-tls-footer .footer-actions {
  justify-content: space-between;
  width: 100%;
}

.panel-tls-hint {
  flex: 1 1 auto;
  min-width: 0;
  font-size: 12px;
  line-height: 1.6;
}

@media (max-width: 960px) {
  .cert-grid,
  .cert-input-grid {
    grid-template-columns: 1fr;
  }
}

@media (max-width: 620px) {
  .panel-tls-footer .footer-actions {
    flex-direction: column;
    align-items: stretch;
  }

  .panel-tls-footer .el-button {
    width: 100%;
  }
}
</style>
