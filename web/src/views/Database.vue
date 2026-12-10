<template>
  <div class="page" v-loading="loading">
    <div class="page-head">
      <div>
        <h1>{{ t('database.title') }}</h1>
        <div class="muted" style="margin-top: 4px">{{ t('database.subtitle') }}</div>
      </div>
      <div class="page-actions">
        <el-button :icon="Refresh" circle :loading="loading" @click="load" />
      </div>
    </div>

    <el-alert
      v-if="loadError"
      :title="loadError"
      type="error"
      :closable="false"
      show-icon
      style="margin-bottom: 16px"
    />

    <el-alert
      v-if="backupWarning"
      :title="backupWarning"
      type="warning"
      :closable="false"
      show-icon
      style="margin-bottom: 16px"
    />

    <template v-if="stats">
      <div class="grid grid-4 mt-20">
        <div class="stat-card">
          <div class="top">
            <div>
              <div class="label">{{ t('database.fileSize') }}</div>
              <div class="value">{{ formatBytes(stats.file_size) }}</div>
            </div>
            <div class="stat-icon tone-blue"><el-icon><Coin /></el-icon></div>
          </div>
          <div class="hint">{{ t('database.fileSizeHint') }}</div>
        </div>
        <div class="stat-card">
          <div class="top">
            <div>
              <div class="label">{{ t('database.liveData') }}</div>
              <div class="value">{{ formatBytes(stats.live_bytes) }}</div>
            </div>
            <div class="stat-icon tone-green"><el-icon><Files /></el-icon></div>
          </div>
          <div class="hint">{{ t('database.liveDataHint') }}</div>
        </div>
        <div class="stat-card">
          <div class="top">
            <div>
              <div class="label">{{ t('database.freeSpace') }}</div>
              <div class="value" :style="{ color: stats.free_bytes > 0 ? '#d97706' : undefined }">{{ formatBytes(stats.free_bytes) }}</div>
            </div>
            <div class="stat-icon tone-amber"><el-icon><Delete /></el-icon></div>
          </div>
          <div class="hint">{{ t('database.freeSpaceHint') }}</div>
        </div>
        <div class="stat-card">
          <div class="top">
            <div>
              <div class="label">{{ t('database.freeRatio') }}</div>
              <div class="value" :style="{ color: freeRatio >= 0.25 ? '#dc2626' : freeRatio >= 0.1 ? '#d97706' : '#059669' }">{{ freeRatioText }}</div>
            </div>
            <div class="stat-icon tone-amber"><el-icon><Odometer /></el-icon></div>
          </div>
          <div class="hint">{{ t('database.freeRatioHint') }}</div>
        </div>
      </div>

      <div class="grid grid-2 mt-20">
        <div class="k-card">
          <div class="card-head">
            <div>
              <h3>{{ t('database.overview') }}</h3>
              <div class="sub">{{ t('database.overviewSub') }}</div>
            </div>
          </div>
          <div class="db-info-row">
            <span>{{ t('database.pageSize') }}</span>
            <span class="mono">{{ stats.page_size }} B</span>
          </div>
          <div class="db-info-row">
            <span>{{ t('database.pageCount') }}</span>
            <span class="mono">{{ stats.page_count }}</span>
          </div>
          <div class="db-info-row">
            <span>{{ t('database.freelistCount') }}</span>
            <span class="mono">{{ stats.freelist_count }}</span>
          </div>
          <div class="db-info-row">
            <span>{{ t('database.walSize') }}</span>
            <span class="mono">{{ formatBytes(stats.wal_size) }}</span>
          </div>
          <div class="db-info-row">
            <span>{{ t('database.shmSize') }}</span>
            <span class="mono">{{ formatBytes(stats.shm_size) }}</span>
          </div>
          <div class="db-info-row">
            <span>{{ t('database.autoVacuum') }}</span>
            <span class="mono">{{ autoVacuumText }}</span>
          </div>
          <div class="db-info-row">
            <span>{{ t('database.journalMode') }}</span>
            <span class="mono">{{ stats.journal_mode.toUpperCase() }}</span>
          </div>
          <div class="db-info-row">
            <span>{{ t('database.backupLimit') }}</span>
            <span class="mono">{{ formatBytes(stats.backup_limit_bytes) }}</span>
          </div>
        </div>

        <div class="k-card">
          <div class="card-head">
            <div>
              <h3>{{ t('database.vacuumTitle') }}</h3>
              <div class="sub">{{ t('database.vacuumDesc') }}</div>
            </div>
          </div>

          <div class="db-free">
            <div class="db-free-value">{{ formatBytes(stats.free_bytes) }}</div>
            <div class="muted">{{ t('database.freeSpace') }} · {{ freeRatioText }}</div>
          </div>
          <el-progress :percentage="freeRatioPercent" :status="freeRatio >= 0.25 ? 'warning' : 'success'" :stroke-width="10" />

          <el-alert
            :title="advice"
            :type="adviceType"
            :closable="false"
            show-icon
            style="margin-top: 16px"
          />

          <div class="flex gap-10" style="margin-top: 16px; flex-wrap: wrap">
            <el-button type="primary" :loading="vacuuming" :disabled="vacuuming" @click="runVacuum">
              {{ vacuuming ? t('database.vacuumRunning') : t('database.vacuumBtn') }}
            </el-button>
            <el-button @click="router.push('/settings/backup')">{{ t('database.backupHintAction') }}</el-button>
          </div>
          <div class="muted db-vacuum-hint">{{ t('database.vacuumHint') }}</div>

          <div v-if="lastResult" class="db-result">
            <div class="db-result-title">{{ t('database.lastResult') }}</div>
            <div class="db-result-grid">
              <div>
                <div class="db-result-label">{{ t('database.before') }}</div>
                <div class="db-result-value">{{ formatBytes(lastResult.before_bytes) }}</div>
              </div>
              <div>
                <div class="db-result-label">{{ t('database.after') }}</div>
                <div class="db-result-value">{{ formatBytes(lastResult.after_bytes) }}</div>
              </div>
              <div>
                <div class="db-result-label">{{ t('database.freed') }}</div>
                <div class="db-result-value">{{ formatBytes(lastResult.freed_bytes) }}</div>
              </div>
            </div>
            <div class="muted" style="margin-top: 10px; font-size: 12px">
              {{ t('database.duration') }}: {{ durationText(lastResult.duration_ms) }}
            </div>
          </div>
        </div>
      </div>
    </template>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Coin, Delete, Files, Odometer, Refresh } from '@element-plus/icons-vue'
import { api } from '../api'
import { apiErrorMessage } from '../utils'
import type { DatabaseStats, DatabaseVacuumResult } from '../types'

const { t } = useI18n()
const router = useRouter()

const loading = ref(false)
const vacuuming = ref(false)
const stats = ref<DatabaseStats | null>(null)
const lastResult = ref<DatabaseVacuumResult | null>(null)
const loadError = ref('')

const freeRatio = computed(() => {
  if (!stats.value || stats.value.page_count <= 0) return 0
  return stats.value.freelist_count / stats.value.page_count
})
const freeRatioPercent = computed(() => Math.min(100, Math.round(freeRatio.value * 1000) / 10))
const freeRatioText = computed(() => `${(freeRatio.value * 100).toFixed(1)}%`)
const adviceType = computed(() => (freeRatio.value >= 0.25 ? 'warning' : freeRatio.value >= 0.1 ? 'info' : 'success'))
const advice = computed(() => {
  if (freeRatio.value >= 0.25) return t('database.adviceHigh')
  if (freeRatio.value >= 0.1) return t('database.adviceModerate')
  return t('database.adviceHealthy')
})
const autoVacuumText = computed(() => {
  if (stats.value?.auto_vacuum === 1) return t('database.autoVacuumFull')
  if (stats.value?.auto_vacuum === 2) return t('database.autoVacuumIncremental')
  return t('database.autoVacuumNone')
})
const backupWarning = computed(() => {
  if (!stats.value || stats.value.backup_limit_bytes <= 0) return ''
  // 留出 20% 余量，避免数据库接近备份包硬上限时才发现无法下载备份。
  if (stats.value.file_size >= stats.value.backup_limit_bytes * 0.8) return t('database.backupLimitWarning')
  return ''
})

async function load(): Promise<void> {
  loading.value = true
  loadError.value = ''
  try {
    stats.value = await api.get<DatabaseStats>('/database/stats')
  } catch (error: unknown) {
    loadError.value = apiErrorMessage(error, t('database.loadFailed'))
  } finally {
    loading.value = false
  }
}

async function runVacuum(): Promise<void> {
  try {
    await ElMessageBox.confirm(t('database.vacuumConfirm'), t('database.vacuumConfirmTitle'), {
      confirmButtonText: t('database.vacuumBtn'),
      cancelButtonText: t('common.cancel'),
      type: 'warning'
    })
  } catch (error: unknown) {
    if (error !== 'cancel' && error !== 'close') ElMessage.error(apiErrorMessage(error))
    return
  }

  vacuuming.value = true
  try {
    const result = await api.post<DatabaseVacuumResult>('/database/vacuum')
    lastResult.value = result
    if (result.stats) {
      stats.value = result.stats
    } else {
      await load()
    }
    if (result.freed_bytes > 0) {
      ElMessage.success(t('database.vacuumDone', { freed: formatBytes(result.freed_bytes) }))
    } else {
      ElMessage.info(t('database.vacuumNoop'))
    }
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error, t('database.vacuumFailed')))
  } finally {
    vacuuming.value = false
  }
}

function formatBytes(bytes?: number): string {
  if (!bytes || bytes < 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let value = bytes
  let index = 0
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024
    index++
  }
  return `${value >= 10 || index === 0 ? Math.round(value) : value.toFixed(1)} ${units[index]}`
}

function durationText(ms?: number): string {
  if (!ms || ms < 0) return t('common.none')
  if (ms < 1000) return `${ms} ms`
  return `${(ms / 1000).toFixed(1)} s`
}

onMounted(load)
</script>

<style scoped>
.db-info-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 11px 0;
  border-bottom: 1px solid var(--kp-border);
  font-size: 14px;
}

.db-info-row:last-child {
  border-bottom: 0;
}

.db-free {
  display: flex;
  align-items: baseline;
  gap: 10px;
  margin-bottom: 12px;
}

.db-free-value {
  font-size: 30px;
  font-weight: 700;
  letter-spacing: -0.03em;
}

.db-vacuum-hint {
  margin-top: 10px;
  font-size: 12px;
  line-height: 1.7;
}

.db-result {
  margin-top: 16px;
  padding: 14px;
  border: 1px solid #dbe5fc;
  border-radius: 12px;
  background: var(--kp-primary-soft);
}

.db-result-title {
  margin-bottom: 10px;
  font-size: 13px;
  font-weight: 600;
}

.db-result-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}

.db-result-label {
  color: var(--kp-muted);
  font-size: 12px;
}

.db-result-value {
  margin-top: 4px;
  font-weight: 600;
}

@media (max-width: 720px) {
  .db-result-grid {
    grid-template-columns: 1fr;
  }
}
</style>
