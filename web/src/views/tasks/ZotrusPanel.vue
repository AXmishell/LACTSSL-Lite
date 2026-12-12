<template>
  <el-drawer v-model="visible" :title="t('tasks.logTitle', { name: currentTask?.name || '' })" size="560px">
    <!-- 加载日志时在标题前显示转圈，提示当前正在加载。title 属性保留用于抽屉的 aria-label。 -->
    <template #header="{ titleId, titleClass }">
      <span :id="titleId" role="heading" aria-level="2" :class="titleClass" class="log-drawer-title">
        <el-icon v-if="headerLoading" class="is-loading" :size="16" aria-hidden="true"><Loading /></el-icon>
        <span>{{ t('tasks.logTitle', { name: currentTask?.name || '' }) }}</span>
      </span>
    </template>
    <div class="log-list">
      <!-- 首次加载或切换任务时用占位转圈，避免 v-loading 白罩一闪而过。 -->
      <div v-if="logLoading && !logs.length" class="log-loading" role="status" aria-live="polite">
        <el-icon class="is-loading" :size="22"><Loading /></el-icon>
        <span>{{ t('common.loading') }}</span>
      </div>
      <div v-else-if="!logs.length" class="muted log-empty">{{ t('tasks.noLogs') }}</div>
      <div v-for="log in logs" :key="log.id" class="log-row">
        <div class="log-dot" :style="{ background: logColor(log.level) }"></div>
        <div class="log-body">
          <div class="log-msg">{{ log.message }}</div>
          <div class="log-time">
            <span v-if="logKindKey(log)" class="log-kind">{{ t(logKindKey(log)) }}</span>
            {{ formatDate(log.created_at) }} · {{ log.source }}
          </div>
        </div>
        <el-tag :type="levelType(log.level)" size="small" effect="plain">{{ log.level }}</el-tag>
      </div>
    </div>
    <template #footer>
      <el-button @click="refreshLogs(false)" :loading="logLoading">{{ t('tasks.refreshLogs') }}</el-button>
      <el-button
        type="danger"
        plain
        :icon="Delete"
        :loading="clearingLogs"
        :disabled="!logs.length"
        @click="clearLogs"
      >
        {{ t('tasks.clearLogs') }}
      </el-button>
    </template>
  </el-drawer>
</template>

<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Delete, Loading } from '@element-plus/icons-vue'
import { api } from '../../api'
import { apiErrorMessage, formatDate, levelType } from '../../utils'
import type { LogEntry, Task } from '../../types'

const props = defineProps<{
  tasks: Task[]
}>()

const { t } = useI18n()
const visible = ref(false)
const logLoading = ref(false)
const headerLoading = ref(false)
const clearingLogs = ref(false)
const logs = ref<LogEntry[]>([])
const currentTask = ref<Task | null>(null)
let logTimer: ReturnType<typeof setInterval> | null = null

// 标题前的转圈对任意日志请求生效；手动加载时保证至少可见 400ms，
// 自动刷新则延迟 250ms 再点亮，避免本地请求过快导致每 5 秒闪一下。
const HEADER_MIN_VISIBLE_MS = 400
const HEADER_SILENT_DELAY_MS = 250
let headerPending = 0
let headerVisibleUntil = 0
let headerShowTimer: ReturnType<typeof setTimeout> | null = null
let headerHideTimer: ReturnType<typeof setTimeout> | null = null

const LOG_ERROR_THROTTLE_MS = 30000
let lastLogErrorAt = 0

function startHeaderLoading(silent: boolean): void {
  headerPending++
  if (headerHideTimer) {
    clearTimeout(headerHideTimer)
    headerHideTimer = null
  }
  if (silent) {
    if (!headerLoading.value && !headerShowTimer) {
      headerShowTimer = setTimeout(() => {
        headerShowTimer = null
        if (headerPending > 0) headerLoading.value = true
      }, HEADER_SILENT_DELAY_MS)
    }
    return
  }
  if (headerShowTimer) {
    clearTimeout(headerShowTimer)
    headerShowTimer = null
  }
  headerLoading.value = true
  headerVisibleUntil = Math.max(headerVisibleUntil, Date.now() + HEADER_MIN_VISIBLE_MS)
}

function stopHeaderLoading(): void {
  if (headerPending > 0) headerPending--
  if (headerPending > 0) return
  // 请求结束时静默刷新的延迟点亮还没触发，直接取消即可。
  if (headerShowTimer) {
    clearTimeout(headerShowTimer)
    headerShowTimer = null
    headerLoading.value = false
    return
  }
  const remaining = headerVisibleUntil - Date.now()
  if (remaining <= 0) {
    headerLoading.value = false
    return
  }
  if (headerHideTimer) clearTimeout(headerHideTimer)
  headerHideTimer = setTimeout(() => {
    headerHideTimer = null
    headerLoading.value = false
  }, remaining)
}

// 自动刷新日志失败只提示，避免刷屏。
function notifyLogError(error: unknown): void {
  const now = Date.now()
  if (now - lastLogErrorAt < LOG_ERROR_THROTTLE_MS) return
  lastLogErrorAt = now
  ElMessage.error(apiErrorMessage(error))
  console.warn('failed to load task logs', error)
}

async function open(task: Task): Promise<void> {
  // 切换任务时先清空上一份日志，避免旧内容在新数据回来前短暂闪现。
  if (currentTask.value?.id !== task.id) {
    logs.value = []
  }
  currentTask.value = task
  visible.value = true
  await refreshLogs(false)
}

async function refreshLogs(silent = false): Promise<void> {
  if (!currentTask.value) return
  if (!silent) logLoading.value = true
  startHeaderLoading(silent)
  try {
    logs.value = (await api.get<LogEntry[]>(`/tasks/${currentTask.value.id}/logs`)) || []
  } catch (error: unknown) {
    if (!silent) ElMessage.error(apiErrorMessage(error))
    else notifyLogError(error)
  } finally {
    if (!silent) logLoading.value = false
    stopHeaderLoading()
  }
}

async function clearLogs(): Promise<void> {
  if (!currentTask.value) return
  try {
    await ElMessageBox.confirm(
      t('tasks.clearLogsConfirm', { name: currentTask.value.name }),
      t('tasks.clearLogsTitle'),
      {
        confirmButtonText: t('tasks.clearLogs'),
        cancelButtonText: t('tasks.cancel'),
        type: 'warning'
      }
    )
  } catch {
    return
  }
  clearingLogs.value = true
  try {
    const data = await api.delete<{ deleted: number }>(`/tasks/${currentTask.value.id}/logs`)
    ElMessage.success(t('tasks.logsCleared', { count: data?.deleted || 0 }))
    await refreshLogs(false)
  } catch (error: unknown) {
    ElMessage.error(apiErrorMessage(error))
  } finally {
    clearingLogs.value = false
  }
}

function logColor(level: string): string {
  const map: Record<string, string> = { success: '#10b981', warning: '#f59e0b', error: '#ef4444' }
  return map[level] || '#3b82f6'
}

function logKindKey(log: LogEntry): string {
  if (log.kind === 'execution') return 'tasks.logExecution'
  if (log.category === 'operation') return 'tasks.logOperation'
  return ''
}

onMounted(() => {
  logTimer = setInterval(() => {
    if (!visible.value) return
    if (currentTask.value) {
      const latest = props.tasks.find((task) => task.id === currentTask.value?.id)
      if (latest) currentTask.value = latest
    }
    void refreshLogs(true)
  }, 5000)
})
onUnmounted(() => {
  if (logTimer) clearInterval(logTimer)
  if (headerShowTimer) clearTimeout(headerShowTimer)
  if (headerHideTimer) clearTimeout(headerHideTimer)
})

defineExpose({ open })
</script>

<style scoped>
.log-drawer-title {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}
.log-drawer-title .el-icon {
  color: var(--el-color-primary);
}
.log-loading {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 10px;
  padding: 48px 0;
  color: #94a3b8;
  font-size: 13px;
}
.log-loading .el-icon {
  color: var(--el-color-primary);
}
.log-empty {
  padding: 40px 0;
  text-align: center;
}
.log-row {
  display: flex;
  gap: 12px;
  align-items: flex-start;
  padding: 12px 0;
  border-bottom: 1px dashed #eef1f6;
}
.log-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  margin-top: 5px;
  flex: none;
}
.log-body {
  flex: 1;
  min-width: 0;
}
.log-msg {
  font-size: 13px;
  line-height: 1.7;
  word-break: break-word;
}
.log-time {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  font-size: 11px;
  color: #94a3b8;
  margin-top: 4px;
}
.log-kind {
  display: inline-block;
  padding: 0 6px;
  border-radius: 999px;
  background: #eff6ff;
  color: #1d4ed8;
  line-height: 16px;
}
</style>
