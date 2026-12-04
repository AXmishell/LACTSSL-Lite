import { createI18n, type LocaleMessageValue } from 'vue-i18n'
import { localeMeta, fallbackLocale, localeFallbacks } from './registry'
import { readStorage, writeStorage } from '../storage'

export { localeMeta }

const STORAGE_KEY = 'lactssl.locale'

// 自动发现 locales 目录下的翻译文件：新增一门语言只需新增一个文件。
const modules = import.meta.glob('./locales/*.ts', { eager: true })
const messages: Record<string, Record<string, LocaleMessageValue>> = {}
for (const [path, module] of Object.entries(modules)) {
  const match = path.match(/([^/]+)\.ts$/)
  if (match) messages[match[1]] = (module as { default: Record<string, LocaleMessageValue> }).default
}

function detectLocale(): string {
  const stored = readStorage(STORAGE_KEY)
  if (stored && Object.prototype.hasOwnProperty.call(messages, stored)) return stored
  const candidates = [navigator.language, ...(navigator.languages || [])]
  for (const candidate of candidates) {
    if (!candidate) continue
    if (Object.prototype.hasOwnProperty.call(messages, candidate)) return candidate
    const normalized = candidate.replace(/_/g, '-').toLowerCase()
    // 繁体中文的各种写法（zh-Hant、zh-HK、zh-MO 等）统一匹配到 zh-TW。
    if (/^zh-(hant|tw|hk|mo)\b/.test(normalized) && messages['zh-TW']) return 'zh-TW'
    const base = normalized.split('-')[0]
    const match = Object.keys(messages).find((locale) => locale.toLowerCase().split('-')[0] === base)
    if (match) return match
  }
  return fallbackLocale
}

export const i18n = createI18n({
  legacy: false,
  locale: detectLocale(),
  fallbackLocale: localeFallbacks,
  messages,
  missingWarn: false,
  fallbackWarn: false
})

export function currentLocale(): string {
  return String(i18n.global.locale.value)
}

export function availableLocales(): string[] {
  return Object.keys(messages).filter((locale) => !!localeMeta[locale])
}

export function elementLocaleFor(locale: string) {
  return localeMeta[locale]?.element || localeMeta[fallbackLocale].element
}

export function setLocale(locale: string): void {
  const target = messages[locale] ? locale : fallbackLocale
  i18n.global.locale.value = target
  writeStorage(STORAGE_KEY, target)
  const meta = localeMeta[target]
  document.documentElement.lang = target
  document.documentElement.dir = meta?.dir || 'ltr'
}

// 页面启动时同步一次 <html lang/dir>，确保无障碍与字体选择正确。
setLocale(currentLocale())

export function t(key: string, params?: Record<string, unknown>): string {
  return i18n.global.t(key, params || {})
}
