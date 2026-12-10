import axios, { type AxiosError, type AxiosRequestConfig, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios'
import { reactive } from 'vue'
import type { ApiError } from './types'
import { currentLocale, t } from './i18n'
import { removeStorage } from './storage'
import { apiErrorMessage } from './utils'
import { markLockNotice } from './feedback'

declare global {
  interface Window {
    __LACTSSL_LITE_API_BASE__?: string
  }
}

// 服务端在 index.html 中注入包含门禁入口的接口前缀（/<entry>/api）。
// 兜底值仅用于极端未注入场景（例如直接打开构建产物），正常由 Go 或 Vite 注入。
export const apiBase = window.__LACTSSL_LITE_API_BASE__ || '/api'
// 登录和安装使用裸路径；门禁入口只在首次访问时写入 HttpOnly 门禁 Cookie。
export const loginPath = '/login'
export const installPath = '/install'

// 解锁页解锁后默认回到仪表盘，此时无需携带 redirect 查询参数。
export function unlockLocation(redirect: string): { path: string; query?: Record<string, string> } {
  return redirect && redirect !== '/dashboard'
    ? { path: '/unlock', query: { redirect } }
    : { path: '/unlock' }
}

const csrfHeader = 'X-LACTSSL-Lite-CSRF'

// 读取单个 Cookie；同名的 __Host- 与非前缀 Cookie 可能同时存在。
function readCookie(name: string): string | null {
  const match = document.cookie.match(new RegExp('(?:^|;\\s*)' + name + '=([^;]*)'))
  return match ? decodeURIComponent(match[1]) : null
}

// 双提交 CSRF：服务端下发非 HttpOnly 的 lactssl_csrf Cookie，前端把它放进请求头。
// 旧会话尚未拿到 Cookie 时发送占位值，服务端会退回兼容校验。
function csrfToken(): string {
  // 必须优先 __Host-：从明文切换到 HTTPS（或升级旧版本）后，浏览器里可能同时
  // 保留旧的 lactssl_csrf 和新的 __Host-lactssl_csrf。document.cookie 的顺序
  // 由浏览器决定，若先匹配到旧值，服务端却优先校验 __Host-，所有写操作都会
  // 被当成 CSRF 失败并提示“请先登录”。
  return readCookie('__Host-lactssl_csrf') ?? readCookie('lactssl_csrf') ?? '1'
}

// 旧版本把 JWT 存在 localStorage，切换为 HttpOnly Cookie 后顺手清理。
removeStorage('lactssl.token')

const http = axios.create({
  baseURL: apiBase,
  timeout: 180000,
  withCredentials: true
})

http.interceptors.request.use((config) => {
  // Cookie 认证依赖自定义头抵御 CSRF；同源请求不会触发预检。
  config.headers[csrfHeader] = csrfToken()
  // 让后端按当前界面语言返回错误消息、动态元数据与持久化日志。
  config.headers['X-LACTSSL-Lite-Language'] = currentLocale()
  return config
})

// 会话级再认证：敏感操作返回 403 + reauth_required 时，统一弹出一次
// 密码对话框，成功后自动重试原请求；5 分钟内不再重复询问。
// TOTP 仅用于登录，其他敏感操作不再询问动态验证码。
export const reauthState = reactive({
  visible: false,
  password: '',
  loading: false,
  error: ''
})

let reauthPromise: Promise<boolean> | null = null
let resolveReauth: ((ok: boolean) => void) | null = null

// ensureReauth 打开对话框并等待用户完成或取消；并发请求共享同一次提权。
export function ensureReauth(): Promise<boolean> {
  if (reauthPromise) return reauthPromise
  reauthState.visible = true
  reauthState.password = ''
  reauthState.error = ''
  reauthPromise = new Promise<boolean>((resolve) => {
    resolveReauth = resolve
  })
  return reauthPromise
}

// submitReauth 提交再认证；成功后唤醒所有等待中的请求。
export async function submitReauth(): Promise<void> {
  if (reauthState.loading) return
  reauthState.loading = true
  reauthState.error = ''
  try {
    await http.post('/auth/reauth', {
      password: reauthState.password
    })
    reauthState.visible = false
    const resolve = resolveReauth
    resolveReauth = null
    reauthPromise = null
    resolve?.(true)
  } catch (error: unknown) {
    reauthState.error = apiErrorMessage(error)
  } finally {
    reauthState.loading = false
  }
}

// cancelReauth 关闭对话框并让等待中的请求按原错误失败。
export function cancelReauth(): void {
  reauthState.visible = false
  const resolve = resolveReauth
  resolveReauth = null
  reauthPromise = null
  resolve?.(false)
}

// isRecord 用于收窄后端返回的任意 JSON 对象，避免动态类型扩散。
function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
}

function stringField(source: Record<string, unknown>, key: string): string {
  const value = source[key]
  return typeof value === 'string' ? value : ''
}

function booleanField(source: Record<string, unknown>, key: string): boolean {
  return source[key] === true
}

type RetriableConfig = InternalAxiosRequestConfig & { _reauthRetried?: boolean }

http.interceptors.response.use(
  (response): AxiosResponse => {
    // 代理或门禁入口配置错误时可能返回 index.html，先校验响应类型，
    // 避免把 HTML 当成业务数据（例如误判系统初始化状态）。
    const contentType = String(response.headers['content-type'] || '')
    if (response.status !== 204 && response.data !== '' && !contentType.includes('application/json')) {
      throw new Error(t('api.nonJson'))
    }
    const body: unknown = response.data
    // 后端统一返回 { success, data }，这里直接解包业务数据。
    // axios 的类型仍按 AxiosResponse 约束拦截器，实际返回的是解包后的业务数据。
    if (isRecord(body) && Object.prototype.hasOwnProperty.call(body, 'success')) {
      return body.data as AxiosResponse
    }
    return body as AxiosResponse
  },
  async (error: unknown) => {
    if (!axios.isAxiosError(error)) return Promise.reject(error)
    const data: unknown = error.response?.data
    const body = isRecord(data) ? data : null
    const config = error.config as RetriableConfig | undefined
    const url = String(config?.url || '')
    if (
      error.response?.status === 403 &&
      body?.reauth_required === true &&
      !config?._reauthRetried &&
      !url.includes('/auth/reauth')
    ) {
      if (config) config._reauthRetried = true
      if (await ensureReauth()) {
        if (!config) return Promise.reject(makeApiError(data, error))
        return http.request(config)
      }
    }
    return Promise.reject(makeApiError(data, error))
  }
)

// 会话被服务端强制退出（IP 变化、并发登录或被顶替）时，把原因暂存到
// sessionStorage，登录页读取并展示一次，避免用户被静默跳转后不明所以。
export const sessionNoticeStorageKey = 'lactssl.sessionNotice'
const sessionNoticeCodes = [
  'api.error.session_ip_changed',
  'api.error.session_ip_concurrent',
  'api.error.session_replaced'
]

function rememberSessionNotice(message: string): void {
  if (!message) return
  try {
    window.sessionStorage.setItem(sessionNoticeStorageKey, message)
  } catch (_) {
    // 隐私模式下 sessionStorage 可能不可用，忽略即可。
  }
}

// makeApiError 把 axios 错误转换为统一的 ApiError，供拦截器与重试逻辑复用。
function makeApiError(data: unknown, error: AxiosError, fallback?: string, overrideMessage = false): ApiError {
  const body = isRecord(data) ? data : null
  const url = error.config?.url || ''
  const serverMessage = body ? stringField(body, 'message') : ''
  const message = overrideMessage
    ? fallback || t('api.networkError')
    : serverMessage || fallback || (error.code === 'ECONNABORTED' ? t('api.timeout') : t('api.networkError'))
  // 数据库锁定时服务端返回 423；这不是登录失效，必须区别于 401 处理。
  const locked = error.response?.status === 423 || body?.locked === true
  // 多个并行请求可能同时命中锁定态，记录文案后由全局提示层只展示一次。
  if (locked) markLockNotice(message)
  if (
    locked &&
    window.location.pathname !== '/unlock' &&
    window.location.pathname !== '/recover' &&
    window.location.pathname !== loginPath &&
    window.location.pathname !== installPath
  ) {
    // 全局兜底：任何敏感接口在锁定时都统一引导到解锁页，保留当前地址用于回跳。
    window.dispatchEvent(new Event('lactssl:locked'))
  }
  if (!locked && error.response?.status === 401) {
    // 即使 /auth/me 不触发跳转，也要记录被服务端强制退出的原因，
    // 供登录页在路由守卫或登录状态探测后展示一次。
    if (body && sessionNoticeCodes.includes(stringField(body, 'code'))) {
      rememberSessionNotice(serverMessage)
    }
    // /auth/me 是登录状态探测，401 属于正常结果，不应触发跳转。
    if (!url.includes('/auth/login') && !url.includes('/auth/me')) {
      window.dispatchEvent(new Event('lactssl:unauthorized'))
      if (window.location.pathname !== loginPath) {
        window.location.assign(loginPath)
      }
    }
  }
  const err = new Error(message) as ApiError
  err.data = data
  err.status = error.response?.status
  err.totpRequired = body ? booleanField(body, 'totp_required') : false
  err.passkeyRequired = body ? booleanField(body, 'passkey_required') : false
  err.reauthRequired = body ? booleanField(body, 'reauth_required') : false
  err.locked = locked
  err.unlockRequired = locked || (body ? booleanField(body, 'unlock_required') : false)
  return err
}

function request<T>(config: AxiosRequestConfig): Promise<T> {
  return http.request(config) as unknown as Promise<T>
}

export const api = {
  get: <T = unknown>(url: string, params?: Record<string, unknown>, headers?: Record<string, string>) =>
    request<T>({ method: 'GET', url, params, headers }),
  post: <T = unknown>(url: string, data?: unknown, headers?: Record<string, string>) =>
    request<T>({ method: 'POST', url, data, headers }),
  // postSlow 用于 ACME 申请等可能等待 DNS 传播的请求，前端超时放宽到 10 分钟。
  postSlow: <T = unknown>(url: string, data?: unknown, headers?: Record<string, string>) =>
    request<T>({ method: 'POST', url, data, headers, timeout: 600000 }),
  put: <T = unknown>(url: string, data?: unknown, headers?: Record<string, string>) =>
    request<T>({ method: 'PUT', url, data, headers }),
  delete: <T = unknown>(url: string, headers?: Record<string, string>) => request<T>({ method: 'DELETE', url, headers }),
  deleteWithBody: <T = unknown>(url: string, data?: unknown, headers?: Record<string, string>) =>
    request<T>({ method: 'DELETE', url, data, headers })
}

// errorText 保留旧调用方式；新代码优先使用 utils 中的 apiErrorMessage。
export function errorText(error: unknown): string {
  return apiErrorMessage(error)
}

// 统一读取文件下载地址。会话在 HttpOnly Cookie 中，fetch 同源请求会自动携带。
// 私钥导出等敏感下载返回 reauth_required 时，先完成统一再认证再重试一次。
export async function downloadFile(url: string, filename: string, init?: RequestInit, retried = false): Promise<void> {
  const headers = new Headers(init?.headers)
  if (init?.method && init.method !== 'GET') {
    headers.set(csrfHeader, csrfToken())
  }
  headers.set('X-LACTSSL-Lite-Language', currentLocale())
  const response = await fetch(`${apiBase}${url}`, {
    credentials: 'same-origin',
    ...init,
    headers
  })
  if (!response.ok) {
    let message = t('api.downloadFailed')
    let totpRequired = false
    let reauthRequired = false
    let locked = response.status === 423
    try {
      const body: unknown = await response.clone().json()
      if (isRecord(body)) {
        message = stringField(body, 'message') || message
        totpRequired = booleanField(body, 'totp_required')
        reauthRequired = booleanField(body, 'reauth_required')
        locked = locked || booleanField(body, 'locked')
      }
    } catch {
      // 忽略非 JSON 响应
    }
    if (reauthRequired && !retried && (await ensureReauth())) {
      return downloadFile(url, filename, init, true)
    }
    if (locked) markLockNotice(message)
    const error = new Error(message) as ApiError
    error.totpRequired = totpRequired
    error.reauthRequired = reauthRequired
    error.locked = locked
    error.unlockRequired = locked
    throw error
  }
  const blob = await response.blob()
  const link = document.createElement('a')
  link.href = URL.createObjectURL(blob)
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(link.href)
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    const area = document.createElement('textarea')
    area.value = text
    document.body.appendChild(area)
    area.select()
    const ok = document.execCommand('copy')
    area.remove()
    return ok
  }
}
