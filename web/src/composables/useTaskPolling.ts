// 任务列表轮询：仅在存在执行中任务时每 2 秒刷新一次，
// 失败时按节流提示用户，避免后台轮询把所有错误都吞掉。
import { onMounted, onUnmounted, type Ref } from 'vue'
import { ElMessage } from 'element-plus'
import { api } from '../api'
import { t } from '../i18n'
import { apiErrorMessage } from '../utils'
import type { Task } from '../types'

const TASK_POLL_MS = 2000
// 触发执行后服务端要过一小段时间才写入 running，先观察几轮再判断是否已结束。
const TASK_POLL_MIN_TICKS = 3
const POLL_ERROR_THROTTLE_MS = 30000

export function hasRunningTasks(tasks: Task[]): boolean {
  // pending 只会短暂出现在服务端重启恢复或刚创建时；已暂停或未安排下次执行
  // （例如停止自动续期后）的任务不应让它一直轮询。
  return tasks.some(
    (task) => task.status === 'running' || (task.status === 'pending' && task.enabled && !!task.next_run_at)
  )
}

export interface TaskPollingOptions {
  tasks: Ref<Task[]>
  intervalMs?: number
  minTicks?: number
  errorThrottleMs?: number
}

export function useTaskPolling(options: TaskPollingOptions) {
  const intervalMs = options.intervalMs ?? TASK_POLL_MS
  const minTicks = options.minTicks ?? TASK_POLL_MIN_TICKS
  const errorThrottleMs = options.errorThrottleMs ?? POLL_ERROR_THROTTLE_MS
  let timer: ReturnType<typeof setInterval> | null = null
  let busy = false
  let ticks = 0
  let lastErrorAt = 0

  function start(): void {
    if (timer) return
    ticks = 0
    timer = setInterval(() => {
      void poll()
    }, intervalMs)
    void poll()
  }

  function stop(): void {
    if (!timer) return
    clearInterval(timer)
    timer = null
  }

  // 轮询只静默更新任务列表，不触发整页 loading，避免执行期间列表反复闪烁。
  async function poll(): Promise<void> {
    if (busy || document.visibilityState === 'hidden') return
    busy = true
    try {
      const list = await api.get<Task[]>('/tasks')
      if (list) options.tasks.value = list
      ticks += 1
      if (hasRunningTasks(options.tasks.value)) start()
      else if (ticks >= minTicks) stop()
    } catch (error: unknown) {
      const now = Date.now()
      if (now - lastErrorAt >= errorThrottleMs) {
        lastErrorAt = now
        ElMessage.error(apiErrorMessage(error, t('common.loadFailed')))
        console.warn('failed to poll tasks', error)
      }
    } finally {
      busy = false
    }
  }

  // 标签页重新可见时立即补一次刷新，避免后台期间状态已经变化却还在轮询旧数据。
  function onVisibilityChange(): void {
    if (document.visibilityState === 'visible') void poll()
  }

  onMounted(() => {
    document.addEventListener('visibilitychange', onVisibilityChange)
  })
  onUnmounted(() => {
    stop()
    document.removeEventListener('visibilitychange', onVisibilityChange)
  })

  return { start, stop, poll }
}
