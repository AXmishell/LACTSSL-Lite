import { readStorage, removeStorage, writeStorage } from './storage'

// 预取记录保存在 localStorage：同一浏览器在有效期内无论刷新还是新开标签页，
// 都不再重复拉取控制台资源。
const PREFETCH_KEY = 'lactssl:assets-prefetched-at'
// 预取有效期与静态资源 HTTP 缓存的 max-age 保持一致，均为 2 小时。
const PREFETCH_TTL_MS = 2 * 60 * 60 * 1000

// 构建时展开成动态 import 映射，调用后才真正下载 chunk；
// 因此不会影响首屏关键路径，登录后再一次性拉取剩余页面。
const consoleModules = import.meta.glob('./views/**/*.vue')
const componentModules = import.meta.glob('./components/**/*.vue')

let inflight: Promise<void> | null = null

function prefetchedWithinTTL(now: number): boolean {
  const raw = readStorage(PREFETCH_KEY)
  if (!raw) return false
  const at = Number(raw)
  return Number.isFinite(at) && now - at >= 0 && now - at < PREFETCH_TTL_MS
}

// prefetchConsoleAssets 在登录成功后预取控制台全部前端资源。
// 浏览器模块缓存会让随后的路由懒加载直接复用这里下载的 chunk；
// 资源响应本身也会按服务端 Cache-Control 缓存 2 小时。
export function prefetchConsoleAssets(): Promise<void> {
  if (inflight) return inflight

  const now = Date.now()
  if (prefetchedWithinTTL(now)) return Promise.resolve()

  // 先写入时间戳，避免登录跳转与 Layout 挂载并发触发重复下载。
  writeStorage(PREFETCH_KEY, String(now))
  const loaders = [...Object.values(consoleModules), ...Object.values(componentModules)]
  inflight = Promise.allSettled(loaders.map((load) => load()))
    .then((results) => {
      // 离线或发布升级导致 chunk 缺失时清除记录，下次进入控制台重新尝试。
      if (results.some((result) => result.status === 'rejected')) {
        removeStorage(PREFETCH_KEY)
      }
    })
    .finally(() => {
      inflight = null
    })
  return inflight
}
