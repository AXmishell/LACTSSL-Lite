<template>
  <div>
    <div class="page-head">
      <div><h1>{{ t('settings.title') }}</h1></div>
      <div class="page-actions">
        <el-button :icon="Refresh" circle :loading="loading" @click="reload" />
      </div>
    </div>

    <SettingsCard title="LACTSSL-Lite" :sub="t('settings.aboutDesc')">
      <template #icon>
        <img src="/logo.svg" alt="LACTSSL-Lite" style="width: 46px; height: 46px" />
      </template>
      <template #status>
        <span class="tag-soft tag-gray">{{ meta?.version || t('common.none') }}</span>
      </template>

      <div class="about-build muted">
        <span>{{ t('settings.buildVersion') }}</span>
        <span class="mono">{{ meta?.version || t('common.none') }}</span>
        <span>{{ t('settings.buildArch') }}</span>
        <span class="mono">{{ status?.build_arch || t('common.none') }}</span>
      </div>

      <div class="grid grid-2 about-grid">
        <div class="about-panel">
          <div class="card-head"><h3>{{ t('settings.features') }}</h3></div>
          <div class="about-feature"><el-icon color="#10b981"><CircleCheck /></el-icon>{{ t('settings.feature1') }}</div>
          <div class="about-feature"><el-icon color="#10b981"><CircleCheck /></el-icon>{{ t('settings.feature2') }}</div>
          <div class="about-feature"><el-icon color="#10b981"><CircleCheck /></el-icon>{{ t('settings.feature3') }}</div>
          <div class="about-feature"><el-icon color="#10b981"><CircleCheck /></el-icon>{{ t('settings.feature4') }}</div>
          <div class="about-feature"><el-icon color="#10b981"><CircleCheck /></el-icon>{{ t('settings.feature5') }}</div>
        </div>
        <div class="about-panel">
          <div class="card-head"><h3>{{ t('settings.techStack') }}</h3></div>
          <div class="about-line"><span>{{ t('settings.backend') }}</span><span class="mono">Go + Gin + SQLite</span></div>
          <div class="about-line"><span>{{ t('settings.frontend') }}</span><span class="mono">Vue 3 + Vite + Element Plus</span></div>
          <div class="about-line"><span>{{ t('settings.acme') }}</span><span class="mono">lego / RFC 8555</span></div>
          <div class="about-line"><span>{{ t('settings.storage') }}</span><span class="mono">SQLite (encrypted)</span></div>
          <div class="about-line"><span>{{ t('settings.repo') }}</span><a href="https://github.com/AXmishell/LACTSSL-Lite" target="_blank" rel="noreferrer">github.com/AXmishell/LACTSSL-Lite</a></div>
        </div>
      </div>

      <div class="settings-section">
        <div class="section-head">
          <h3>{{ t('settings.systemInfo') }}</h3>
        </div>
        <div class="about-table-wrap">
          <table class="about-table about-table-h">
            <thead>
              <tr>
                <th scope="col">{{ t('common.status') }}</th>
                <th scope="col">{{ t('settings.uptime') }}</th>
                <th scope="col">{{ t('settings.startedAt') }}</th>
                <th scope="col">{{ t('settings.goroutines') }}</th>
                <th scope="col">{{ t('settings.threads') }}</th>
                <th scope="col">{{ t('settings.memory') }}</th>
                <th scope="col">{{ t('settings.vmRss') }}</th>
                <th scope="col">{{ t('settings.rssAnon') }}</th>
                <th scope="col">{{ t('settings.vmSwap') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>
                  <span
                    class="tag-soft"
                    :class="status ? 'tag-green' : statusError ? 'tag-red' : 'tag-gray'"
                    :title="statusError || undefined"
                  >
                    {{ status ? t('settings.running') : statusError ? t('settings.statusError') : t('settings.loading') }}
                  </span>
                </td>
                <td class="mono">{{ uptimeText }}</td>
                <td class="mono">{{ status ? formatDate(status.started_at) : t('common.none') }}</td>
                <td class="mono">{{ status?.goroutines ?? t('common.none') }}</td>
                <td class="mono">{{ status?.threads ?? t('common.none') }}</td>
                <td class="mono">{{ memoryText }}</td>
                <td class="mono">{{ formatBytes(status?.memory_rss) }}</td>
                <td class="mono">{{ formatBytes(status?.memory_anon) }}</td>
                <td class="mono">{{ formatBytes(status?.memory_swap) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="settings-section">
        <div class="section-head">
          <h3>{{ t('settings.restartTitle') }}</h3>
        </div>
        <p class="muted">{{ t('settings.restartDesc') }}</p>
        <div class="about-restart">
          <span class="tag-soft tag-gray">
            {{
              status?.restart_manager
                ? t('settings.restartManager', { manager: status.restart_manager })
                : t('settings.restartManagerNone')
            }}
          </span>
          <el-button
            type="danger"
            plain
            :icon="SwitchButton"
            :loading="restarting"
            :disabled="!status?.restart_manager"
            @click="restartService"
          >
            {{ t('settings.restartService') }}
          </el-button>
        </div>
        <p v-if="status && !status.restart_manager" class="muted about-restart-hint">
          {{ t('settings.restartUnavailable') }}
        </p>
      </div>
    </SettingsCard>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import { CircleCheck, Refresh, SwitchButton } from '@element-plus/icons-vue'
import SettingsCard from '../../components/settings/SettingsCard.vue'
import { api } from '../../api'
import { loadMeta } from '../../store'
import { apiErrorMessage, formatDate } from '../../utils'
import type { Meta } from '../../types'

interface ProgramStatus {
  version: string
  build_time: string
  build_arch: string
  pid: number
  boot_id: string
  restart_manager: string
  started_at: string
  uptime_seconds: number
  go_version: string
  goroutines: number
  threads: number
  memory_alloc: number
  memory_heap: number
  memory_sys: number
  memory_rss: number
  memory_anon: number
  memory_vsz: number
  memory_swap: number
}

const { t } = useI18n()

const loading = ref(false)
const restarting = ref(false)
const meta = ref<Meta | null>(null)
const status = ref<ProgramStatus | null>(null)
const statusError = ref('')
let lastStatusErrorAt = 0
const statusAt = ref(0)
const now = ref(Date.now())
let statusTimer: number | undefined
let clockTimer: number | undefined

const uptimeText = computed(() => {
  const base = status.value?.uptime_seconds || 0
  const extra = statusAt.value ? Math.floor((now.value - statusAt.value) / 1000) : 0
  const seconds = base + extra
  const days = Math.floor(seconds / 86400)
  const hours = Math.floor((seconds % 86400) / 3600)
  const minutes = Math.floor((seconds % 3600) / 60)
  if (days > 0) return t('status.durationDaysHours', { days, hours })
  if (hours > 0) return t('status.durationHoursMinutes', { hours, minutes })
  if (minutes > 0) return t('status.durationMinutes', { minutes })
  return t('status.durationSeconds', { seconds })
})

const memoryText = computed(() => {
  if (!status.value) return t('common.none')
  return `${formatBytes(status.value.memory_alloc)} / ${formatBytes(status.value.memory_heap)}`
})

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

async function loadStatus(): Promise<void> {
  try {
    status.value = await api.get<ProgramStatus>('/status')
    statusAt.value = Date.now()
    now.value = Date.now()
    statusError.value = ''
  } catch (error: unknown) {
    status.value = null
    statusAt.value = 0
    statusError.value = apiErrorMessage(error, t('settings.statusUnavailable'))
    // 状态每 10 秒轮询一次，失败提示按分钟节流，避免持续弹窗。
    const nowMs = Date.now()
    if (nowMs - lastStatusErrorAt >= 60000) {
      lastStatusErrorAt = nowMs
      ElMessage.error(statusError.value)
    }
    console.warn('failed to load status', error)
  }
}

async function reload(): Promise<void> {
  loading.value = true
  try {
    const [metaData] = await Promise.all([loadMeta(true), loadStatus()])
    meta.value = metaData
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    loading.value = false
  }
}

async function restartService(): Promise<void> {
  const manager = status.value?.restart_manager
  if (!manager || restarting.value) return
  try {
    await ElMessageBox.confirm(t('settings.restartConfirm', { manager }), t('settings.restartTitle'), {
      type: 'warning',
      confirmButtonText: t('common.confirm'),
      cancelButtonText: t('common.cancel')
    })
  } catch {
    return
  }
  const previousBoot = status.value?.boot_id || ''
  restarting.value = true
  try {
    await api.post('/system/restart')
    ElMessage.success(t('settings.restartRequested'))
    await waitForRestart(previousBoot)
  } catch (error: unknown) {
    restarting.value = false
    ElMessage.error(apiErrorMessage(error))
  }
}

async function waitForRestart(previousBoot: string): Promise<void> {
  const deadline = Date.now() + 90000
  while (Date.now() < deadline) {
    await new Promise((resolve) => window.setTimeout(resolve, 1500))
    try {
      const next = await api.get<ProgramStatus>('/status')
      if (next.boot_id !== previousBoot) {
        ElMessage.success(t('settings.restartDone'))
        window.location.reload()
        return
      }
    } catch {
      // 进程退出与新进程启动期间连接失败属于预期，继续等待。
    }
  }
  restarting.value = false
  ElMessage.warning(t('settings.restartTimeout'))
}

onMounted(() => {
  reload()
  now.value = Date.now()
  clockTimer = window.setInterval(() => {
    now.value = Date.now()
  }, 1000)
  statusTimer = window.setInterval(loadStatus, 10000)
})

onUnmounted(() => {
  if (clockTimer !== undefined) window.clearInterval(clockTimer)
  if (statusTimer !== undefined) window.clearInterval(statusTimer)
})
</script>

<style scoped>
.about-build {
  display: grid;
  grid-template-columns: auto minmax(0, 1fr);
  gap: 4px 18px;
  margin: 8px 0 18px;
}

.about-grid {
  margin-top: 0;
}

.about-panel {
  padding: 18px;
  border: 1px solid var(--kp-border);
  border-radius: 14px;
  background: #fbfcfe;
}

.about-panel .card-head {
  margin-bottom: 12px;
}

@media (max-width: 860px) {
  .card-head {
    flex-wrap: wrap;
  }
}

.about-feature {
  display: flex;
  align-items: center;
  gap: 9px;
  font-size: 13px;
  padding: 7px 0;
  color: #334155;
}
.about-table-wrap {
  margin-top: 12px;
  overflow-x: auto;
  border: 1px solid #eef1f6;
  border-radius: 10px;
}
.about-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}
.about-table th,
.about-table td {
  padding: 10px 12px;
  border-bottom: 1px solid #eef1f6;
}
.about-table th {
  background: #fbfcfe;
  font-weight: 600;
  color: #475569;
  white-space: normal;
  line-height: 1.35;
}
.about-table td {
  color: #334155;
}
.about-table td.mono {
  color: #334155;
}
/* 转置布局：指标名一行、指标值一行 */
.about-table-h th,
.about-table-h td {
  text-align: center;
  vertical-align: middle;
  border-right: 1px solid #eef1f6;
}
.about-table-h td {
  white-space: nowrap;
}
.about-table-h th:last-child,
.about-table-h td:last-child {
  border-right: none;
}
.about-table-h tbody tr td {
  padding-top: 12px;
  padding-bottom: 12px;
}
.about-table-h tbody tr:last-child td {
  border-bottom: none;
}
.about-restart {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
  margin-top: 12px;
}
.about-restart-hint {
  margin-top: 10px;
  line-height: 1.6;
}
</style>
