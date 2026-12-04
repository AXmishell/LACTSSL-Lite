import { reactive } from 'vue'
import { api } from './api'
import { clearLockNotice } from './feedback'
import type { CryptoStatus, Meta, Settings, User } from './types'

// 加密状态在前端缓存；后端尚未提供接口时 loaded 保持 false，页面按未启用处理。
export interface CryptoState {
  initialized: boolean
  unlocked: boolean
  locked: boolean
  recoveryKeySet: boolean
  keyId: string
  loaded: boolean
}

export interface AppState {
  user: User | null
  meta: Meta | null
  settings: Settings | null
  crypto: CryptoState
}

// 会话令牌存放在 HttpOnly Cookie 中，前端只保留内存状态。
export const state = reactive<AppState>({
  user: null,
  meta: null,
  settings: null,
  crypto: {
    initialized: false,
    unlocked: false,
    locked: false,
    recoveryKeySet: false,
    keyId: '',
    loaded: false
  }
})

export function logout(): void {
  state.user = null
  state.settings = null
  state.meta = null
  clearCryptoStatus()
}

export async function loadUser(force = false): Promise<User | null> {
  if (state.user && !force) return state.user
  state.user = await api.get<User>('/auth/me')
  return state.user
}

export async function loadMeta(force = false): Promise<Meta> {
  if (state.meta && !force) return state.meta
  state.meta = await api.get<Meta>('/meta')
  return state.meta
}

export async function loadSettings(force = false): Promise<Settings> {
  if (state.settings && !force) return state.settings
  state.settings = await api.get<Settings>('/settings')
  return state.settings
}

// loadCryptoStatus 读取数据库加密状态；锁定状态不依赖登录会话。
export async function loadCryptoStatus(force = false): Promise<CryptoState> {
  if (state.crypto.loaded && !force) return state.crypto
  const data = await api.get<CryptoStatus>('/crypto/status')
  state.crypto.initialized = !!data?.initialized
  state.crypto.unlocked = !!data?.unlocked
  state.crypto.locked = !!data?.locked || (!!data?.initialized && !data?.unlocked)
  state.crypto.recoveryKeySet = !!data?.recovery_key_set
  state.crypto.keyId = data?.key_id || ''
  state.crypto.loaded = true
  // 解锁后重置锁定提示节流，下一次重启锁定仍会提示一次。
  if (state.crypto.unlocked) clearLockNotice()
  return state.crypto
}

export function clearCryptoStatus(): void {
  state.crypto.initialized = false
  state.crypto.unlocked = false
  state.crypto.locked = false
  state.crypto.recoveryKeySet = false
  state.crypto.keyId = ''
  state.crypto.loaded = false
}

// 令牌失效时同步清理内存状态，避免页面残留登录信息。
window.addEventListener('lactssl:unauthorized', () => {
  state.user = null
  state.settings = null
  state.meta = null
  clearCryptoStatus()
})
