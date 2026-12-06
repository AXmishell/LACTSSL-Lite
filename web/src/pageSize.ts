import { ref, watch, type Ref } from 'vue'
import { readStorage, writeStorage } from './storage'

// 常用每页条数预设；具体上限由调用方传入，未传入时不设上限。
export const PAGE_SIZE_OPTIONS = [25, 50, 100, 200, 500, 1000]

const STORAGE_PREFIX = 'lactssl.pageSize.'

function normalize(value: number, min: number, max: number, fallback: number): number {
  if (!Number.isFinite(value)) return fallback
  const rounded = Math.floor(value)
  if (rounded < min) return fallback
  if (rounded > max) return max
  return rounded
}

/**
 * 每页条数偏好：首次使用默认值，之后写入 localStorage，
 * 刷新页面或重新进入列表时沿用上次选择。
 */
export function usePageSize(
  key: string,
  fallback: number,
  min = 1,
  max = Number.POSITIVE_INFINITY
): Ref<number> {
  const storageKey = STORAGE_PREFIX + key
  const raw = readStorage(storageKey)
  const stored = raw === null || raw.trim() === '' ? Number.NaN : Number(raw)
  const value = ref(normalize(stored, min, max, fallback))
  watch(value, (next) => {
    writeStorage(storageKey, String(next))
  })
  return value
}
