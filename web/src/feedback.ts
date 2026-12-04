// 全局错误提示去重。
//
// 数据库重启后处于锁定状态时，页面上多个并行请求（设置页尤其明显）会同时
// 返回 423，各页面的 catch 都会各自弹一次相同的“数据库已加密”提示，形成
// 一长串重复消息。这里在 ElMessage.error 这一统一出口做两件事：
//   1. 同一个锁定提示在当前锁定周期内只展示一次，解锁后重置；
//   2. 其它完全相同的错误文案在短时间内只展示一次，避免并行请求刷屏。
import { ElMessage } from 'element-plus'

const DUPLICATE_WINDOW_MS = 2000

let lastText = ''
let lastAt = 0
let lockText = ''
let lockShown = false

// markLockNotice 由 API 层在收到 423 时调用，记录当前锁定提示文案。
export function markLockNotice(text: string): void {
  if (!text) return
  if (text !== lockText) {
    lockText = text
    lockShown = false
  }
}

// clearLockNotice 在数据库解锁后重置，保证下一次锁定仍能提示一次。
export function clearLockNotice(): void {
  lockText = ''
  lockShown = false
}

function messageText(params: unknown): string {
  if (typeof params === 'string') return params.trim()
  if (params && typeof params === 'object' && 'message' in params) {
    const message = (params as { message?: unknown }).message
    return typeof message === 'string' ? message.trim() : ''
  }
  return ''
}

function shouldShow(text: string): boolean {
  if (!text) return true
  if (lockText && text === lockText) {
    if (lockShown) return false
    lockShown = true
    return true
  }
  const now = Date.now()
  if (text === lastText && now - lastAt < DUPLICATE_WINDOW_MS) return false
  lastText = text
  lastAt = now
  return true
}

// installFeedback 包装 ElMessage.error。必须在挂载应用前调用，确保所有
// 页面在运行时拿到的是同一个已包装的方法。
export function installFeedback(): void {
  const originalError = ElMessage.error
  ElMessage.error = ((params: Parameters<typeof originalError>[0], appContext?: Parameters<typeof originalError>[1]) => {
    if (!shouldShow(messageText(params))) return { close: () => undefined }
    return originalError(params, appContext)
  }) as typeof ElMessage.error
}
