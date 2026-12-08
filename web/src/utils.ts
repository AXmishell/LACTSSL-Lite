// 前端通用格式化与状态映射工具。

import type { ApiError, Certificate, FieldDef } from './types'
import { currentLocale, t } from './i18n'

export type TagType = 'success' | 'info' | 'warning' | 'danger'

export interface StateInfo {
  label: string
  type: TagType
}

// apiErrorMessage 把未知错误收敛成可展示文案。
// 业务错误（ApiError）在 api 层已转换为带 message 的 Error，这里无需再读取 data。
export function apiErrorMessage(error: unknown, fallback?: string): string {
  if (error instanceof Error && error.message.trim()) return error.message
  if (typeof error === 'string' && error.trim()) return error.trim()
  return fallback || t('common.operationFailed')
}

// isApiError 收窄业务错误：ApiError 只给 Error 追加可选字段，因此任意 Error 都可安全视为 ApiError。
export function isApiError(error: unknown): error is ApiError {
  return error instanceof Error
}

export function parseDate(value?: string | null): Date | null {
  if (!value) return null
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? null : date
}

export function formatDate(value?: string | null, withTime = true): string {
  const date = parseDate(value)
  if (!date) return t('common.none')
  const options: Intl.DateTimeFormatOptions = {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit'
  }
  if (withTime) {
    options.hour = '2-digit'
    options.minute = '2-digit'
  }
  return new Intl.DateTimeFormat(currentLocale(), options).format(date)
}

export function fromNow(value?: string | null): string {
  const date = parseDate(value)
  if (!date) return t('common.none')
  const diff = date.getTime() - Date.now()
  const abs = Math.abs(diff)
  if (abs < 60 * 1000) return t('status.justNow')
  const formatter = new Intl.RelativeTimeFormat(currentLocale(), { numeric: 'auto' })
  if (abs < 60 * 60 * 1000) return formatter.format(Math.round(diff / 60000), 'minute')
  if (abs < 24 * 60 * 60 * 1000) return formatter.format(Math.round(diff / 3600000), 'hour')
  if (abs < 30 * 24 * 60 * 60 * 1000) return formatter.format(Math.round(diff / 86400000), 'day')
  return formatDate(value, false)
}

export function daysLeft(value?: string | null): number {
  const date = parseDate(value)
  if (!date) return 0
  return Math.ceil((date.getTime() - Date.now()) / 86400000)
}

export function isExpired(value?: string | null): boolean {
  const date = parseDate(value)
  return date !== null && date.getTime() < Date.now()
}

export function certState(cert?: Pick<Certificate, 'not_after' | 'status'> | null): StateInfo {
  if (!cert) return { label: t('status.unknown'), type: 'info' }
  if (cert.status === 'revoked') return { label: t('status.revoked'), type: 'danger' }
  if (isExpired(cert.not_after)) return { label: t('status.expired'), type: 'danger' }
  const left = daysLeft(cert.not_after)
  if (left <= 30) return { label: t('status.daysLeft', { days: left }), type: left <= 7 ? 'danger' : 'warning' }
  return { label: t('status.valid'), type: 'success' }
}

export function taskState(status?: string | null): StateInfo {
  const map: Record<string, StateInfo> = {
    pending: { label: t('status.pendingTask'), type: 'info' },
    running: { label: t('status.running'), type: 'warning' },
    success: { label: t('status.success'), type: 'success' },
    partial: { label: t('status.partial'), type: 'warning' },
    rate_limited: { label: t('status.rateLimited'), type: 'warning' },
    waiting_dns: { label: t('status.waitingDNS'), type: 'warning' },
    stopped: { label: t('status.stopped'), type: 'info' },
    failed: { label: t('status.failed'), type: 'danger' }
  }
  return (status && map[status]) || { label: status || t('status.unknown'), type: 'info' }
}

export function monitorState(status?: string | null): StateInfo {
  const map: Record<string, StateInfo> = {
    valid: { label: t('status.valid'), type: 'success' },
    expiring: { label: t('status.expiring'), type: 'warning' },
    expired: { label: t('status.expired'), type: 'danger' },
    error: { label: t('status.error'), type: 'danger' },
    pending: { label: t('status.pending'), type: 'info' }
  }
  return (status && map[status]) || { label: status || t('status.unknown'), type: 'info' }
}

export function levelType(level?: string | null): TagType {
  const map: Record<string, TagType> = { success: 'success', info: 'info', warning: 'warning', error: 'danger' }
  return (level && map[level]) || 'info'
}

export function providerLabel(value: string, groups?: { value: string; label: string }[][]): string {
  for (const group of groups || []) {
    for (const item of group) {
      if (item.value === value) return item.label
    }
  }
  return value
}

export function splitLines(text?: string | null): string[] {
  return String(text || '')
    .split(/[\n,;]/)
    .map((item) => item.trim())
    .filter(Boolean)
}

// normalizeDomainToken 清洗单个域名输入，规则与后端 util.NormalizeDomains 保持一致。
export function normalizeDomainToken(value: string): string {
  let domain = String(value || '').trim().toLowerCase()
  domain = domain.replace(/^https?:\/\//, '')
  const cut = domain.search(/[/:]/)
  if (cut >= 0) domain = domain.slice(0, cut)
  return domain.replace(/\.$/, '')
}

// isValidDomain 按后端 util.ValidDomain 的规则校验单个域名，支持泛域名。
// allowSingleLabel 仅供私有 CA 使用：公网 ACME CA 仍要求带点的域名。
export function isValidDomain(value: string, allowSingleLabel = false): boolean {
  const domain = normalizeDomainToken(value).replace(/^\*\./, '')
  if (!domain) return false
  // 默认规则：长度 >= 3 且必须包含点，与公网 CA 的域名要求一致。
  if (!allowSingleLabel && (domain.length < 3 || domain.length > 253 || !domain.includes('.'))) return false
  // 私有 CA 允许单标签（如 localhost），这时只限制多标签域名的总长度。
  if (allowSingleLabel && domain.length > 253) return false
  if (domain.startsWith('.') || domain.endsWith('.') || domain.includes('..')) return false
  return domain
    .split('.')
    .every((part) => part.length > 0 && part.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(part))
}

// invalidDomainLines 逐行校验域名列表，返回行号与原始内容，便于逐行提示而不阻断整份列表。
export function invalidDomainLines(
  text?: string | null,
  allowSingleLabel = false
): Array<{ line: number; domain: string }> {
  const invalid: Array<{ line: number; domain: string }> = []
  String(text || '')
    .split(/\r?\n/)
    .forEach((raw, index) => {
      raw.split(/[,;\s]+/).forEach((token) => {
        const domain = token.trim()
        if (domain && !isValidDomain(domain, allowSingleLabel)) invalid.push({ line: index + 1, domain })
      })
    })
  return invalid
}

// fieldVisible 判断带 show_if 条件的字段在当前配置下是否应显示。
// 条件字段缺省时使用同组字段的默认值，与表单初始值保持一致。
export function fieldVisible(
  field: FieldDef,
  fields: FieldDef[],
  config: Record<string, string> | undefined
): boolean {
  const condition = field.show_if
  if (!condition) return true
  const source = fields.find((item) => item.key === condition.key)
  const value = config?.[condition.key] || source?.default || ''
  if (condition.values?.length) {
    return condition.values.includes(value)
  }
  return value === condition.value
}

// formatSize 把字节数格式化成插件页使用的 MB/KB/B 单位。
export function formatSize(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`
  if (bytes >= 1024) return `${Math.round(bytes / 1024)} KB`
  return `${bytes} B`
}

// formatVersion 为版本号补一次 v 前缀；插件脚本可能已经返回 v4.35.2。
export function formatVersion(version: string): string {
  const value = version.trim()
  return /^v/i.test(value) ? value : `v${value}`
}

export function shortDomains(domains?: string[] | null, max = 2): string {
  if (!domains || !domains.length) return t('common.none')
  if (domains.length <= max) return domains.join(', ')
  return `${domains.slice(0, max).join(', ')} ${t('status.etc', { count: domains.length - max })}`
}
