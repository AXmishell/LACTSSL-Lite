<template>
  <div class="page table-page monitor-page">
    <div class="page-head">
      <div>
        <h1>{{ t('monitors.title') }}</h1>
      </div>
      <div class="page-actions">
        <el-button :icon="Refresh" circle @click="load" />
        <el-button type="primary" :icon="Plus" @click="openCreate">{{ t('monitors.add') }}</el-button>
      </div>
    </div>

    <div class="monitor-summary">
      <div class="summary-item">
        <span class="summary-num">{{ monitors.length }}</span>
        <span class="muted">{{ t('monitors.total') }}</span>
      </div>
      <div class="summary-item">
        <span class="summary-num" style="color: #10b981">{{ summary.valid }}</span>
        <span class="muted">{{ t('monitors.valid') }}</span>
      </div>
      <div class="summary-item">
        <span class="summary-num" style="color: #f59e0b">{{ summary.expiring }}</span>
        <span class="muted">{{ t('monitors.expiring') }}</span>
      </div>
      <div class="summary-item">
        <span class="summary-num" style="color: #ef4444">{{ summary.problem }}</span>
        <span class="muted">{{ t('monitors.problem') }}</span>
      </div>
    </div>

    <div v-if="!monitors.length && !loading" class="k-card table-fill monitor-empty-card">
      <el-icon size="34" color="#94a3b8"><Monitor /></el-icon>
      <h3 style="margin: 14px 0 6px">{{ t('monitors.emptyTitle') }}</h3>
      <p class="muted" style="margin-top: 0">{{ t('monitors.emptyDesc') }}</p>
      <el-button type="primary" style="margin-top: 12px" @click="openCreate">{{ t('monitors.addFirst') }}</el-button>
    </div>

    <div v-else class="k-card monitor-list table-fill" v-loading="loading">
      <div class="monitor-list-head">
        <span class="monitor-head-name">
          <el-checkbox
            :model-value="allSelected"
            :indeterminate="someSelected"
            :disabled="!monitors.length"
            @change="toggleAll"
          />
          <span>{{ t('monitors.name') }}</span>
        </span>
        <span>{{ t('common.status') }}</span>
        <span>{{ t('monitors.expiresAt') }}</span>
        <span>{{ t('monitors.issuer') }}</span>
        <span>{{ t('monitors.nextCheck') }}</span>
        <span class="monitor-head-actions">{{ t('common.actions') }}</span>
      </div>
      <div class="monitor-scroll">
        <div v-for="monitor in monitors" :key="monitor.id" class="monitor-row" :class="{ 'is-selected': isSelected(monitor) }">
          <div class="monitor-cell monitor-name">
            <el-checkbox
              class="monitor-check"
              :model-value="isSelected(monitor)"
              @change="(value: string | number | boolean) => toggleItem(monitor, Boolean(value))"
            />
            <div class="monitor-icon" :class="`dot-${monitorState(monitor.status).type}`">
              <el-icon><Monitor /></el-icon>
            </div>
            <div class="monitor-name-text">
              <div class="cred-title">{{ monitor.name }}</div>
              <div class="mono cred-meta">{{ monitor.target }}</div>
            </div>
          </div>

          <div class="monitor-cell monitor-status">
            <el-tag :type="monitorState(monitor.status).type" effect="light" round size="small">
              {{ monitorState(monitor.status).label }}
            </el-tag>
          </div>

          <div class="monitor-cell monitor-expires">
            <div class="monitor-strong">{{ monitor.expires_at ? formatDate(monitor.expires_at, false) : t('common.none') }}</div>
            <div class="monitor-sub" :style="{ color: remainingColor(monitor.expires_at) }">
              {{ monitor.expires_at ? t('monitors.days', { days: daysLeft(monitor.expires_at) }) : t('common.none') }}
            </div>
          </div>

          <div class="monitor-cell monitor-issuer">
            <el-tooltip :content="monitor.issuer || t('common.none')" placement="top">
              <span class="monitor-ellipsis">{{ monitor.issuer || t('common.none') }}</span>
            </el-tooltip>
          </div>

          <div class="monitor-cell monitor-next">
            <div class="monitor-strong">{{ monitor.next_check_at ? formatDate(monitor.next_check_at) : t('common.none') }}</div>
            <div class="monitor-sub">{{ t('monitors.everyHours', { hours: monitor.interval_hours }) }}</div>
          </div>

          <div class="monitor-cell monitor-actions">
            <el-button text type="primary" size="small" @click="openDetail(monitor)">{{ t('monitors.details') }}</el-button>
            <el-button text type="primary" size="small" :loading="checking === monitor.id" @click="check(monitor)">{{ t('monitors.checkNow') }}</el-button>
            <el-button text size="small" @click="openEdit(monitor)">{{ t('monitors.edit') }}</el-button>
            <el-button text type="danger" size="small" @click="remove(monitor)">{{ t('monitors.delete') }}</el-button>
          </div>
        </div>
      </div>
      <div class="batch-foot" :class="{ 'is-selecting': showBatchBar && selectedIds.length }">
        <div v-if="showBatchBar && selectedIds.length" class="batch-bar">
          <div class="batch-actions">
            <el-button size="small" type="danger" plain :icon="Delete" :loading="batchDeleting" @click="batchDelete">
              {{ t('monitors.batchDelete') }}
            </el-button>
            <el-button size="small" text :icon="Close" @click="clearSelection">{{ t('monitors.clearSelection') }}</el-button>
          </div>
          <span class="batch-count">{{ t('monitors.selectedCount', { count: selectedIds.length }) }}</span>
        </div>
        <span v-else class="muted">{{ t('common.totalItems', { count: monitors.length }) }}</span>
      </div>
    </div>

    <!-- 证书详情 -->
    <el-drawer
      v-model="detailVisible"
      :size="isNarrow ? '100%' : '760px'"
      destroy-on-close
      :title="detail?.monitor.name || t('monitors.detailTitle')"
    >
      <div v-loading="detailLoading" class="monitor-detail">
        <template v-if="detail">
          <div class="detail-top">
            <div class="detail-head-main">
              <div class="flex gap-10 wrap">
                <el-tag :type="monitorState(detail.monitor.status).type" effect="light" round>
                  {{ monitorState(detail.monitor.status).label }}
                </el-tag>
                <span class="tag-soft tag-gray mono">{{ detail.monitor.target }}</span>
              </div>
              <div class="detail-meta">
                <span>
                  <span class="muted">{{ t('monitors.checkedAt') }}:</span>
                  {{ detail.monitor.last_check_at ? formatDate(detail.monitor.last_check_at) : t('monitors.notChecked') }}
                </span>
                <span v-if="detail.certificate && detail.connection.snapshot_at">
                  <span class="muted">{{ t('monitors.lastSuccessAt') }}:</span>
                  {{ formatDate(detail.connection.snapshot_at) }}
                </span>
              </div>
            </div>
            <div class="detail-head-actions">
              <el-button :icon="Refresh" :loading="detailRefreshing" @click="detailCheck">{{ t('monitors.refresh') }}</el-button>
              <el-button type="primary" :icon="Download" :disabled="!detail.fullchain_pem" @click="downloadCertificate">
                {{ t('monitors.downloadCert') }}
              </el-button>
            </div>
          </div>

          <el-alert
            v-if="detail.stale"
            class="detail-alert"
            type="warning"
            :closable="false"
            show-icon
            :title="t('monitors.staleTitle')"
            :description="t('monitors.staleHint', { time: formatDate(detail.connection.snapshot_at) })"
          />

          <template v-if="detail.certificate">
            <h3 class="detail-section-title">{{ t('monitors.overview') }}</h3>
            <el-descriptions :column="isNarrow ? 1 : 2" border size="small">
              <el-descriptions-item :label="t('certs.subject', { subject: '' }).trim()">
                <span class="break-all">{{ detail.certificate.subject }}</span>
              </el-descriptions-item>
              <el-descriptions-item :label="t('certs.issuer')">
                <span class="break-all">{{ detail.certificate.issuer }}</span>
              </el-descriptions-item>
              <el-descriptions-item :label="t('certs.serial')">
                <span class="mono break-all">{{ detail.certificate.serial || t('common.none') }}</span>
              </el-descriptions-item>
              <el-descriptions-item :label="t('monitors.remainingDays')">
                {{ t('certs.remainingDays', { days: detail.certificate.days_left }) }}
              </el-descriptions-item>
              <el-descriptions-item :label="t('certs.notBefore')">{{ formatDate(detail.certificate.not_before) }}</el-descriptions-item>
              <el-descriptions-item :label="t('certs.notAfter')">{{ formatDate(detail.certificate.not_after) }}</el-descriptions-item>
              <el-descriptions-item :label="t('monitors.signatureAlgorithm')">
                <span class="break-all">{{ detail.certificate.signature_algorithm || t('common.none') }}</span>
              </el-descriptions-item>
              <el-descriptions-item :label="t('monitors.publicKeyAlgorithm')">
                <span class="break-all">
                  {{ detail.certificate.public_key_algorithm || t('common.none') }}
                  <template v-if="detail.certificate.key_bits"> · {{ detail.certificate.key_bits }}</template>
                </span>
              </el-descriptions-item>
            </el-descriptions>

            <div class="detail-section-head">
              <h3 class="detail-section-title">{{ t('certs.includedDomains') }}</h3>
              <el-button
                text
                size="small"
                :icon="CopyDocument"
                :disabled="!detail.certificate.dns_names?.length"
                @click="copyDomains"
              >
                {{ t('monitors.copyDomains') }}
              </el-button>
            </div>
            <div class="flex wrap gap-6">
              <span v-if="detail.certificate.is_wildcard" class="tag-soft tag-amber">{{ t('monitors.wildcard') }}</span>
              <span v-for="domain in detail.certificate.dns_names" :key="domain" class="tag-soft tag-gray">{{ domain }}</span>
              <span v-if="!detail.certificate.dns_names?.length" class="muted">{{ t('common.none') }}</span>
            </div>

            <h3 class="detail-section-title">{{ t('monitors.score') }}</h3>
            <div class="analysis-box">
              <div class="score-ring" :style="{ background: scoreGradient }">
                <span :style="{ color: levelInfo(detail.certificate.level).color }">{{ detail.certificate.score }}</span>
              </div>
              <div class="analysis-main">
                <div class="flex gap-10 wrap">
                  <span class="tag-soft" :class="levelInfo(detail.certificate.level).tag">{{ levelInfo(detail.certificate.level).label }}</span>
                  <span class="muted">{{ t('certs.signatureInfo', { algorithm: detail.certificate.signature_algorithm }) }}</span>
                  <span class="muted">{{ t('certs.validityInfo', { days: detail.certificate.validity_days }) }}</span>
                </div>
                <div v-if="detail.certificate.issues?.length" class="issue-list">
                  <div v-for="issue in detail.certificate.issues" :key="issue" class="issue-item">
                    <el-icon color="#d97706"><Warning /></el-icon>{{ issue }}
                  </div>
                </div>
                <div v-else class="issue-item ok">
                  <el-icon color="#10b981"><CircleCheck /></el-icon>{{ t('certs.noIssues') }}
                </div>
              </div>
            </div>

            <h3 class="detail-section-title">{{ t('certs.chainTab') }}</h3>
            <div v-if="!detail.certificate.chain?.length" class="muted">{{ t('monitors.chainEmpty') }}</div>
            <div v-for="(item, index) in detail.certificate.chain" :key="index" class="chain-item">
              <div class="flex-between">
                <strong>#{{ index + 1 }} {{ index === 0 ? t('certs.leaf') : item.is_ca ? t('certs.intermediate') : t('certs.chain') }}</strong>
                <span class="tag-soft" :class="item.is_ca ? 'tag-blue' : 'tag-green'">{{ item.is_ca ? 'CA' : 'Leaf' }}</span>
              </div>
              <div class="muted mt-12 break-all">{{ t('certs.subject', { subject: item.subject }) }}</div>
              <div class="muted break-all">{{ t('certs.chainIssuer', { issuer: item.issuer }) }}</div>
              <div class="muted">{{ t('certs.validity', { from: formatDate(item.not_before, false), to: formatDate(item.not_after, false) }) }}</div>
              <div class="muted break-all">{{ t('certs.algorithm', { signature: item.signature_algorithm, key: item.public_key }) }}</div>
            </div>
          </template>

          <div v-else class="detail-empty">
            <el-icon size="34" color="#94a3b8"><Document /></el-icon>
            <h3>{{ t('monitors.noDetail') }}</h3>
            <p class="muted">{{ t('monitors.noDetailHint') }}</p>
            <el-button type="primary" :icon="Refresh" :loading="detailRefreshing" @click="detailCheck">
              {{ t('monitors.checkNow') }}
            </el-button>
          </div>

          <h3 class="detail-section-title">{{ t('monitors.connection') }}</h3>
          <el-descriptions :column="isNarrow ? 1 : 2" border size="small">
            <el-descriptions-item :label="t('monitors.tlsVersion')">{{ detail.connection.tls_version || t('common.none') }}</el-descriptions-item>
            <el-descriptions-item :label="t('monitors.cipherSuite')">
              <span class="break-all">{{ detail.connection.cipher_suite || t('common.none') }}</span>
            </el-descriptions-item>
            <el-descriptions-item :label="t('monitors.alpn')">{{ detail.connection.alpn || t('common.none') }}</el-descriptions-item>
            <el-descriptions-item :label="t('monitors.remoteAddr')">
              <span class="mono break-all">{{ detail.connection.remote_addr || t('common.none') }}</span>
            </el-descriptions-item>
            <el-descriptions-item :label="t('monitors.serverName')" :span="isNarrow ? 1 : 2">
              <span class="break-all">{{ detail.connection.server_name || t('common.none') }}</span>
            </el-descriptions-item>
          </el-descriptions>

          <div class="trust-list">
            <div class="trust-item">
              <div class="trust-head">{{ t('monitors.hostnameOk') }}</div>
              <div v-if="detail.trust.hostname_ok" class="trust-status trust-ok">
                <el-icon><CircleCheck /></el-icon>{{ t('monitors.hostnameOk') }}
              </div>
              <div v-else class="trust-status trust-failed">
                <el-icon><CircleClose /></el-icon>{{ t('monitors.hostnameFailed') }}
              </div>
              <div v-if="!detail.trust.hostname_ok && detail.trust.hostname_error" class="trust-error break-all">
                {{ detail.trust.hostname_error }}
              </div>
            </div>
            <div class="trust-item">
              <div class="trust-head">{{ t('certs.chainTab') }}</div>
              <div v-if="!detail.trust.chain_checked" class="trust-status trust-skip">
                <el-icon><Warning /></el-icon>{{ t('monitors.chainUnchecked') }}
              </div>
              <div v-else-if="detail.trust.chain_ok" class="trust-status trust-ok">
                <el-icon><CircleCheck /></el-icon>{{ t('monitors.chainOk') }}
              </div>
              <div v-else class="trust-status trust-failed">
                <el-icon><CircleClose /></el-icon>{{ t('monitors.chainFailed') }}
              </div>
              <div v-if="detail.trust.chain_checked && !detail.trust.chain_ok && detail.trust.chain_error" class="trust-error break-all">
                {{ detail.trust.chain_error }}
              </div>
            </div>
          </div>
        </template>
      </div>
    </el-drawer>

    <el-dialog v-model="dialogVisible" :title="editingId ? t('monitors.editTitle') : t('monitors.addTitle')" width="520px" destroy-on-close>
      <el-form :model="form" label-position="top">
        <el-form-item :label="t('monitors.name')">
          <el-input v-model="form.name" :placeholder="t('monitors.namePlaceholder')" maxlength="60" />
        </el-form-item>
        <el-form-item :label="t('monitors.target')" required>
          <el-input v-model="form.target" :placeholder="t('monitors.targetPlaceholder')" />
          <div class="form-help">{{ t('monitors.targetHelp') }}</div>
        </el-form-item>
        <div class="grid grid-2" style="gap: 0 16px">
          <el-form-item :label="t('monitors.interval')">
            <el-input-number v-model="form.interval_hours" :min="1" :max="720" style="width: 100%" />
            <div class="form-help">{{ t('monitors.hoursUnit') }}</div>
          </el-form-item>
          <el-form-item :label="t('monitors.enabled')">
            <div class="flex gap-10" style="height: 32px">
              <el-switch v-model="form.enabled" />
              <span class="muted">{{ form.enabled ? t('monitors.autoCheck') : t('monitors.paused') }}</span>
            </div>
          </el-form-item>
        </div>
      </el-form>
      <template #footer>
        <el-button @click="dialogVisible = false">{{ t('monitors.cancel') }}</el-button>
        <el-button type="primary" :loading="saving" @click="save">{{ t('monitors.save') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import { CircleCheck, CircleClose, Close, CopyDocument, Delete, Document, Download, Plus, Refresh, Warning } from '@element-plus/icons-vue'
import { api } from '../api'
import { apiErrorMessage, daysLeft, formatDate, monitorState } from '../utils'
import type { Monitor, MonitorDetail } from '../types'

interface MonitorForm {
  name: string
  target: string
  interval_hours: number
  enabled: boolean
}

interface LevelInfo {
  label: string
  color: string
  tag: string
}

const { t } = useI18n()
const loading = ref(false)
const saving = ref(false)
const checking = ref(0)
const monitors = ref<Monitor[]>([])
const dialogVisible = ref(false)
const editingId = ref(0)
const selectedIds = ref<number[]>([])
const showBatchBar = computed(() => selectedIds.value.length > 0)
const batchDeleting = ref(false)
const detailVisible = ref(false)
const detailLoading = ref(false)
const detailRefreshing = ref(false)
const detail = ref<MonitorDetail | null>(null)
const detailId = ref(0)
const isNarrow = ref(false)
let narrowQuery: MediaQueryList | null = null

const form = ref<MonitorForm>({ name: '', target: '', interval_hours: 24, enabled: true })

const allSelected = computed(() => monitors.value.length > 0 && selectedIds.value.length === monitors.value.length)
const someSelected = computed(() => selectedIds.value.length > 0 && !allSelected.value)

const summary = computed(() => {
  let valid = 0, expiring = 0, problem = 0
  for (const item of monitors.value) {
    if (item.status === 'valid') valid++
    else if (item.status === 'expiring') expiring++
    else if (item.status === 'error' || item.status === 'expired') problem++
  }
  return { valid, expiring, problem }
})

function remainingColor(value?: string | null): string {
  if (!value) return '#0f172a'
  const left = daysLeft(value)
  if (left < 0) return '#ef4444'
  if (left <= 30) return '#f59e0b'
  return '#10b981'
}

const certificate = computed(() => detail.value?.certificate || null)

const scoreGradient = computed(() => {
  const score = certificate.value?.score || 0
  const color = levelInfo(certificate.value?.level).color
  return `conic-gradient(${color} 0 ${score}%, #e2e8f0 ${score}% 100%)`
})

function levelInfo(level?: string): LevelInfo {
  const map: Record<string, LevelInfo> = {
    excellent: { label: t('certs.levelExcellent'), color: '#10b981', tag: 'tag-green' },
    good: { label: t('certs.levelGood'), color: '#2563eb', tag: 'tag-blue' },
    warning: { label: t('certs.levelWarning'), color: '#f59e0b', tag: 'tag-amber' },
    danger: { label: t('certs.levelDanger'), color: '#ef4444', tag: 'tag-red' }
  }
  return (level && map[level]) || map.good
}

async function load(): Promise<void> {
  loading.value = true
  try {
    monitors.value = (await api.get<Monitor[]>('/monitors')) || []
    selectedIds.value = []
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    loading.value = false
  }
}

function openCreate(): void {
  editingId.value = 0
  Object.assign(form.value, { name: '', target: '', interval_hours: 24, enabled: true })
  dialogVisible.value = true
}

function openEdit(monitor: Monitor): void {
  editingId.value = monitor.id
  Object.assign(form.value, {
    name: monitor.name,
    target: monitor.target,
    interval_hours: monitor.interval_hours,
    enabled: monitor.enabled
  })
  dialogVisible.value = true
}

async function save(): Promise<void> {
  if (!form.value.target.trim()) {
    ElMessage.warning(t('monitors.targetRequired'))
    return
  }
  saving.value = true
  try {
    const payload = {
      name: form.value.name.trim(),
      target: form.value.target.trim(),
      interval_hours: form.value.interval_hours,
      enabled: form.value.enabled
    }
    const saved = await (editingId.value ? api.put(`/monitors/${editingId.value}`, payload) : api.post('/monitors', payload))
    if (saved === null) return
    ElMessage.success(editingId.value ? t('monitors.updated') : t('monitors.added'))
    dialogVisible.value = false
    await load()
    setTimeout(load, 2500)
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    saving.value = false
  }
}

async function check(monitor: Monitor): Promise<void> {
  checking.value = monitor.id
  try {
    await api.post(`/monitors/${monitor.id}/check`)
    ElMessage.success(t('monitors.checking'))
    setTimeout(async () => {
      await load()
      checking.value = 0
    }, 2200)
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
    checking.value = 0
  }
}

async function openDetail(monitor: Monitor): Promise<void> {
  dialogVisible.value = false
  detailId.value = monitor.id
  detail.value = null
  detailVisible.value = true
  await loadDetail(monitor.id)
}

async function loadDetail(id: number, closeOnError = true): Promise<void> {
  detailLoading.value = true
  try {
    detail.value = await api.get<MonitorDetail>(`/monitors/${id}/detail`)
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
    if (closeOnError) detailVisible.value = false
  } finally {
    detailLoading.value = false
  }
}

async function detailCheck(): Promise<void> {
  const id = detailId.value
  if (!id || detailRefreshing.value) return
  detailRefreshing.value = true
  try {
    await api.post(`/monitors/${id}/check`)
    ElMessage.success(t('monitors.checking'))
    window.setTimeout(() => {
      void refreshDetail(id)
    }, 2500)
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
    detailRefreshing.value = false
  }
}

async function refreshDetail(id: number): Promise<void> {
  try {
    if (detailVisible.value && detailId.value === id) {
      await loadDetail(id, false)
    }
    await load()
  } finally {
    detailRefreshing.value = false
  }
}

function safeFileName(value: string): string {
  const cleaned = value.replace(/[\\/:*?"<>|\s]+/g, '-').replace(/^-+|-+$/g, '')
  return cleaned || 'certificate'
}

function downloadCertificate(): void {
  const pem = detail.value?.fullchain_pem
  if (!pem) {
    ElMessage.warning(t('monitors.noDetail'))
    return
  }
  const name = detail.value?.monitor.name || detail.value?.monitor.target || 'certificate'
  const blob = new Blob([pem], { type: 'application/x-pem-file' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = `${safeFileName(name)}.pem`
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
}

async function copyDomains(): Promise<void> {
  const names = certificate.value?.dns_names || []
  if (!names.length) return
  try {
    await navigator.clipboard.writeText(names.join('\n'))
    ElMessage.success(t('monitors.copied'))
  } catch {
    ElMessage.error(t('monitors.copyFailed'))
  }
}

function applyNarrow(event: MediaQueryList | MediaQueryListEvent): void {
  isNarrow.value = event.matches
}

async function remove(monitor: Monitor): Promise<void> {
  try {
    await ElMessageBox.confirm(t('monitors.deleteConfirm', { name: monitor.name }), t('monitors.deleteTitle'), {
      confirmButtonText: t('common.delete'),
      cancelButtonText: t('common.cancel'),
      type: 'warning'
    })
  } catch (_) {
    return
  }
  try {
    const deleted = await api.delete(`/monitors/${monitor.id}`)
    if (deleted === null) return
    ElMessage.success(t('monitors.deleted'))
    load()
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  }
}

function isSelected(monitor: Monitor): boolean {
  return selectedIds.value.includes(monitor.id)
}

function toggleItem(monitor: Monitor, checked: boolean): void {
  if (checked) {
    if (!selectedIds.value.includes(monitor.id)) selectedIds.value.push(monitor.id)
  } else {
    selectedIds.value = selectedIds.value.filter((id) => id !== monitor.id)
  }
}

function toggleAll(value: string | number | boolean): void {
  selectedIds.value = value ? monitors.value.map((monitor) => monitor.id) : []
}

function clearSelection(): void {
  selectedIds.value = []
}

async function batchDelete(): Promise<void> {
  const ids = [...selectedIds.value]
  if (!ids.length) return
  try {
    await ElMessageBox.confirm(t('monitors.batchDeleteConfirm', { count: ids.length }), t('monitors.batchDeleteTitle'), {
      confirmButtonText: t('common.delete'),
      cancelButtonText: t('common.cancel'),
      type: 'warning'
    })
  } catch (_) {
    return
  }
  batchDeleting.value = true
  let failed = 0
  try {
    for (const id of ids) {
      try {
        await api.delete(`/monitors/${id}`)
      } catch (error: unknown) {
        failed++
        const name = monitors.value.find((monitor) => monitor.id === id)?.name || id
        ElMessage.error(`${name}: ${apiErrorMessage(error)}`)
      }
    }
  } finally {
    batchDeleting.value = false
  }
  if (failed) ElMessage.warning(t('monitors.batchDeleteFailed', { count: failed }))
  else ElMessage.success(t('monitors.batchDeleted', { count: ids.length }))
  await load()
}

onMounted(() => {
  narrowQuery = window.matchMedia('(max-width: 768px)')
  applyNarrow(narrowQuery)
  narrowQuery.addEventListener('change', applyNarrow)
  void load()
})

onBeforeUnmount(() => {
  narrowQuery?.removeEventListener('change', applyNarrow)
  narrowQuery = null
})
</script>

<style scoped>
.monitor-summary {
  display: flex;
  gap: 12px;
  margin-bottom: 18px;
  flex-wrap: wrap;
  flex: none;
}
.summary-item {
  flex: 1;
  min-width: 130px;
  background: #fff;
  border: 1px solid #e6eaf2;
  border-radius: 14px;
  padding: 16px 18px;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.summary-num {
  font-size: 24px;
  font-weight: 700;
  letter-spacing: -0.03em;
}
.monitor-empty-card {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 56px 20px;
  text-align: center;
}
.monitor-list {
  padding: 0;
  overflow: hidden;
  display: flex;
  flex-direction: column;
  min-height: 0;
}
.monitor-scroll {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  scrollbar-width: thin;
  scrollbar-color: #cbd5e1 transparent;
}
.monitor-scroll::-webkit-scrollbar {
  width: 6px;
}
.monitor-scroll::-webkit-scrollbar-track {
  background: transparent;
}
.monitor-scroll::-webkit-scrollbar-thumb {
  background: #cbd5e1;
  border-radius: 3px;
}
.monitor-scroll::-webkit-scrollbar-thumb:hover {
  background: #94a3b8;
}
.monitor-list-head,
.monitor-row {
  display: grid;
  grid-template-columns: minmax(0, 1.8fr) minmax(0, 1.5fr) 120px minmax(0, 1.2fr) 150px 280px;
  align-items: center;
  gap: 16px;
}
.monitor-list-head {
  flex: none;
  padding: 12px 20px;
  background: #f8fafc;
  border-bottom: 1px solid var(--kp-border);
  color: var(--kp-muted);
  font-size: 12px;
  font-weight: 600;
}
.monitor-head-actions {
  text-align: right;
}
.monitor-row {
  padding: 14px 20px;
  border-bottom: 1px solid #f1f5f9;
  transition: background 0.15s ease;
}
.monitor-row:last-child {
  border-bottom: 0;
}
.monitor-row:hover {
  background: #f8fbff;
}
.monitor-row.is-selected {
  background: #f5f9ff;
}
.monitor-row.is-selected:hover {
  background: #eef5ff;
}
.monitor-head-name {
  display: flex;
  align-items: center;
  gap: 10px;
}
.monitor-head-name :deep(.el-checkbox) {
  height: auto;
  margin-right: 0;
}
.monitor-check {
  flex: none;
  margin-right: 0;
}
.monitor-cell {
  min-width: 0;
}
.monitor-name {
  display: flex;
  align-items: center;
  gap: 12px;
}
.monitor-name-text {
  min-width: 0;
}
.monitor-name-text .cred-title {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.monitor-icon {
  flex: none;
  width: 38px;
  height: 38px;
  border-radius: 12px;
  display: grid;
  place-items: center;
  font-size: 17px;
}
.dot-success {
  background: #ecfdf5;
  color: #059669;
}
.dot-warning {
  background: #fffbeb;
  color: #d97706;
}
.dot-danger {
  background: #fef2f2;
  color: #dc2626;
}
.dot-info {
  background: #eff6ff;
  color: #2563eb;
}
.monitor-strong {
  font-size: 13px;
  font-weight: 500;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.monitor-sub {
  font-size: 12px;
  color: #94a3b8;
  margin-top: 3px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.monitor-ellipsis {
  display: block;
  font-size: 12px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.monitor-actions {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 4px;
  flex-wrap: wrap;
}
.form-help {
  font-size: 12px;
  color: #94a3b8;
  margin-top: 6px;
}
.monitor-detail {
  min-height: 120px;
}
.detail-top {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  padding: 4px 0 8px;
  flex-wrap: wrap;
}
.detail-head-main {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.detail-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 18px;
  font-size: 12.5px;
  color: #475569;
}
.detail-head-actions {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.detail-alert {
  margin-bottom: 18px;
}
.detail-section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin: 22px 0 10px;
}
.detail-section-head .detail-section-title {
  margin: 0;
}
.detail-section-title {
  font-size: 14px;
  font-weight: 600;
  color: #0f172a;
  margin: 22px 0 10px;
}
.analysis-box {
  display: flex;
  gap: 22px;
  align-items: center;
  padding: 20px;
  border: 1px solid #e6eaf2;
  border-radius: 16px;
  background: linear-gradient(135deg, #fbfdff, #f5f9ff);
}
.analysis-main {
  flex: 1;
  min-width: 0;
}
.issue-list {
  margin-top: 12px;
  display: flex;
  flex-direction: column;
  gap: 7px;
}
.issue-item {
  display: flex;
  align-items: center;
  gap: 7px;
  font-size: 12.5px;
  color: #b45309;
  background: #fffbeb;
  border-radius: 8px;
  padding: 7px 10px;
}
.issue-item.ok {
  color: #047857;
  background: #ecfdf5;
  margin-top: 12px;
}
.trust-list {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
  margin-top: 14px;
}
.trust-item {
  border: 1px solid var(--kp-border);
  border-radius: 12px;
  padding: 12px 14px;
  background: #fcfdff;
}
.trust-head {
  font-size: 12px;
  color: #94a3b8;
  margin-bottom: 6px;
}
.trust-status {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  font-weight: 500;
}
.trust-ok {
  color: #047857;
}
.trust-failed {
  color: #dc2626;
}
.trust-skip {
  color: #64748b;
}
.trust-error {
  margin-top: 6px;
  font-size: 12px;
  color: #dc2626;
}
.detail-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
  padding: 36px 16px;
  margin-top: 8px;
  border: 1px dashed #e2e8f0;
  border-radius: 16px;
}
.detail-empty h3 {
  margin: 14px 0 6px;
  font-size: 15px;
}
.detail-empty p {
  margin: 0 0 14px;
}

@media (max-width: 1100px) {
  .monitor-list-head {
    display: none;
  }
  .monitor-row {
    grid-template-columns: minmax(0, 1fr) auto;
    grid-template-areas:
      'name actions'
      'status status'
      'expires issuer'
      'next next';
    row-gap: 10px;
  }
  .monitor-name {
    grid-area: name;
  }
  .monitor-status {
    grid-area: status;
  }
  .monitor-expires {
    grid-area: expires;
  }
  .monitor-issuer {
    grid-area: issuer;
  }
  .monitor-next {
    grid-area: next;
  }
  .monitor-actions {
    grid-area: actions;
  }
}

@media (min-width: 861px) {
  /* 表格占满一屏剩余高度，列表在卡片内部滚动。 */
  .monitor-page > .page-head {
    flex: none;
  }
}

@media (max-width: 768px) {
  .detail-top {
    flex-direction: column;
  }
  .detail-head-actions {
    width: 100%;
  }
  .detail-head-actions :deep(.el-button) {
    flex: 1;
  }
  .analysis-box {
    flex-direction: column;
    align-items: flex-start;
    gap: 16px;
  }
  .trust-list {
    grid-template-columns: 1fr;
  }
}
</style>
