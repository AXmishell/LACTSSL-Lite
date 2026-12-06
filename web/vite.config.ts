import { defineConfig, type Plugin } from 'vite'
import vue from '@vitejs/plugin-vue'
import Components from 'unplugin-vue-components/vite'
import { ElementPlusResolver } from 'unplugin-vue-components/resolvers'
import { readFileSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

// 开发服务器需要模拟 Go 服务的门禁入口，并复用 config.yaml 中的监听端口。
const RESERVED_ENTRIES = new Set(['api', 'assets', 'healthz', 'static'])

function normalizeEntry(raw: string): string {
  const entry = raw.trim().replace(/^\/+|\/+$/g, '')
  if (!/^[a-zA-Z0-9_-]{8,32}$/.test(entry) || RESERVED_ENTRIES.has(entry.toLowerCase())) {
    return ''
  }
  return entry
}

// configValue 读取 config.yaml 中指定段落的标量值。
function configValue(section: string, key: string): string {
  try {
    const file = fileURLToPath(new URL('../config.yaml', import.meta.url))
    const lines = readFileSync(file, 'utf8').split(/\r?\n/)
    let current = ''
    for (const line of lines) {
      const top = line.match(/^([A-Za-z0-9_]+):\s*(?:#.*)?$/)
      if (top) {
        current = top[1]
        continue
      }
      if (current !== section) continue
      const match = line.match(new RegExp(`^\\s+${key}:\\s*(.*)$`))
      if (match) return match[1].replace(/\s+#.*$/, '').trim().replace(/^["']|["']$/g, '')
    }
  } catch {
    // 配置文件不存在时使用内置默认值。
  }
  return ''
}

// resolveEntry 优先使用构建环境传入的 LACTSSL_LITE_ENTRY，其次读取 config.yaml。
// 入口是接口路径的一部分，开发服务器必须与后端使用同一个值。
function resolveEntry(): string {
  const fromEnv = process.env.LACTSSL_LITE_ENTRY?.trim()
  if (fromEnv) {
    const normalized = normalizeEntry(fromEnv)
    if (normalized) return normalized
    console.warn(`[lactssl] 忽略无效的 LACTSSL_LITE_ENTRY: ${fromEnv}`)
  }
  return normalizeEntry(configValue('security', 'entry'))
}

// 与 Go 服务保持一致：仅入口页面、/<entry>/api 和 Vite 自身资源可访问，其余路径直接 404，
// 裸 /api 不再是接口地址，避免 SPA fallback 把错误入口或接口请求吞成 index.html。
function entryGuardPlugin(entry: string): Plugin {
  const prefix = `/${entry}`
  const vitePrefixes = ['/@vite/', '/@fs/', '/@id/', '/@react-refresh', '/node_modules/', '/src/', '/assets/', '/public/', '/__']
  const publicFiles = new Set(['/favicon.svg', '/favicon.ico', '/logo.svg'])

  return {
    name: 'lactssl-entry-guard',
    // 仅开发服务器生效，避免构建产物把接口前缀写死进 index.html（生产由 Go 运行时注入）。
    apply: 'serve' as const,
    // 接口统一挂在 /<entry>/api；注入值必须包含门禁入口，页面本身已由入口门禁保护。
    transformIndexHtml() {
      if (!entry) return []
      const script = `window.__LACTSSL_LITE_API_BASE__=${JSON.stringify(`/${entry}/api`)};`
      return [
        {
          tag: 'script',
          children: script,
          injectTo: 'head-prepend' as const
        }
      ]
    },
    configureServer(server) {
      if (!entry) {
        server.config.logger.warn(
          '[lactssl] 未解析到门禁入口（LACTSSL_LITE_ENTRY 为空且 config.yaml 未配置 security.entry）。' +
            '开发环境不会注入接口地址，所有 /<entry>/api 请求都会 404；请先配置 security.entry。'
        )
        // 即使没有入口，也不能把裸 /api 当成可用接口或 SPA 页面返回。
        server.middlewares.use((req, res, next) => {
          const url = req.url || '/'
          const queryIndex = url.indexOf('?')
          const pathname = queryIndex >= 0 ? url.slice(0, queryIndex) : url
          if (pathname === '/api' || pathname.startsWith('/api/')) {
            res.statusCode = 404
            res.setHeader('Cache-Control', 'no-store')
            res.setHeader('Content-Type', 'application/json; charset=utf-8')
            res.end(JSON.stringify({ success: false, message: '接口不存在或已迁移到门禁入口路径' }))
            return
          }
          next()
        })
        return
      }
      server.config.logger.info(`[lactssl] 门禁入口: ${prefix}/`)

      // 开发环境用一个固定 Cookie 模拟 Go 的入口门禁；真实会话仍由后端校验。
      const devEntryCookie = 'lactssl_entry=dev'
      const hasEntryCookie = (req: { headers?: Record<string, unknown> }): boolean => {
        const header = String(req.headers?.cookie || '')
        return header.split(';').some((item) => item.trim() === devEntryCookie)
      }
      const setEntryCookie = (res: { setHeader: (name: string, value: string) => void }): void => {
        res.setHeader('Set-Cookie', `${devEntryCookie}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000`)
      }
      const notFoundPage = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>404 · LACTSSL-Lite</title>
<link rel="stylesheet" href="/src/styles.css?direct">
</head>
<body>
<div id="app">
<div class="shell" style="display:block;min-height:100vh">
  <main class="main-content">
    <div class="page notfound-page" style="min-height:calc(100vh - 72px)">
      <section class="k-card notfound-card">
        <div class="notfound-code" aria-hidden="true">404</div>
        <h2>页面不存在</h2>
        <div class="muted" style="margin-top:4px;font-size:14px">Page not found</div>
        <p class="notfound-desc" style="margin-top:12px">你访问的地址不存在，或门禁入口链接已失效。<br>The address you visited does not exist, or the secure entry link has expired.</p>
        <div class="auth-hint">请通过门禁入口地址重新打开控制台。<br>Reopen the console through the secure entry URL.</div>
      </section>
    </div>
  </main>
</div>
</div>
</body>
</html>`
      const notFound = (
        res: { statusCode: number; setHeader: (name: string, value: string) => void; end: (body: string) => void },
        isPage = true
      ): void => {
        res.statusCode = 404
        res.setHeader('Cache-Control', 'no-store')
        res.setHeader('Content-Type', isPage ? 'text/html; charset=utf-8' : 'text/plain; charset=utf-8')
        res.end(isPage ? notFoundPage : '404 page not found')
      }

      server.middlewares.use((req, res, next) => {
        const url = req.url || '/'
        const queryIndex = url.indexOf('?')
        const pathname = queryIndex >= 0 ? url.slice(0, queryIndex) : url
        const search = queryIndex >= 0 ? url.slice(queryIndex) : ''

        // ACME 协议与 PKI（CRL/OCSP）由 Go 后端提供，开发时直接透传给代理。
        if (pathname.startsWith('/acme/') || pathname.startsWith('/pki/')) {
          next()
          return
        }

        // 访问门禁入口：写入门禁 Cookie，随后切到裸登录页。
        if (pathname === prefix || pathname === `${prefix}/`) {
          setEntryCookie(res)
          res.statusCode = 302
          res.setHeader('Location', `/login${search}`)
          res.end()
          return
        }
        if (pathname.startsWith(`${prefix}/`)) {
          // /<entry>/api 是唯一接口地址，交给 Vite 代理到后端。
          if (pathname === `${prefix}/api` || pathname.startsWith(`${prefix}/api/`)) {
            next()
            return
          }
          // 兼容旧入口下的页面链接，例如 /<entry>/install。
          setEntryCookie(res)
          const rest = pathname.slice(prefix.length)
          const target = ['/login', '/install'].includes(rest) ? rest : '/login'
          res.statusCode = 302
          res.setHeader('Location', `${target}${search}`)
          res.end()
          return
        }
        // 裸 /api 已不再是接口地址，返回 JSON 404，避免误以为仍然可用。
        if (pathname === '/api' || pathname.startsWith('/api/')) {
          res.statusCode = 404
          res.setHeader('Cache-Control', 'no-store')
          res.setHeader('Content-Type', 'application/json; charset=utf-8')
          res.end(JSON.stringify({ success: false, message: '接口不存在或已迁移到门禁入口路径' }))
          return
        }
        // 错误入口下的接口请求返回 JSON，避免被当成 SPA 页面。
        if (/(?:^|\/)api(?:\/|$)/.test(pathname)) {
          res.statusCode = 404
          res.setHeader('Cache-Control', 'no-store')
          res.setHeader('Content-Type', 'application/json; charset=utf-8')
          res.end(JSON.stringify({ success: false, message: '接口不存在或已迁移到门禁入口路径' }))
          return
        }
        // 放行 Vite HMR、源码模块和公共资源。
        if (publicFiles.has(pathname) || vitePrefixes.some((item) => pathname.startsWith(item))) {
          next()
          return
        }
        // 其余页面（/login、/dashboard 等）都需要先拿到入口门禁 Cookie。
        // 开发环境无法校验 Go 的会话，登录态仍由前端路由守卫处理。
        if (/\.[^/]+$/.test(pathname)) {
          notFound(res, false)
          return
        }
        if (!hasEntryCookie(req)) {
          notFound(res)
          return
        }
        if (pathname === '/') {
          res.statusCode = 302
          res.setHeader('Location', '/login')
          res.end()
          return
        }
        next()
      })
    }
  }
}

// 清理构建产物中的注释：Vite 只压缩 JS/CSS，index.html 里的 HTML 注释和
// 内联 <style> 注释会原样保留，而它们最终会通过 go:embed 进入二进制。
function stripCommentsPlugin(): Plugin {
  let outDir = 'dist'
  return {
    name: 'lactssl-strip-comments',
    apply: 'build' as const,
    configResolved(config) {
      outDir = resolve(config.root, config.build.outDir)
    },
    writeBundle() {
      const file = resolve(outDir, 'index.html')
      const html = readFileSync(file, 'utf8')
        // HTML 注释（构建产物中不需要）。
        .replace(/<!--[\s\S]*?-->/g, '')
        // 仅清理 <style> 内的 CSS 注释，避免误伤脚本字符串。
        .replace(/(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi, (_, open: string, css: string, close: string) => {
          return open + css.replace(/\/\*[\s\S]*?\*\//g, '') + close
        })
      writeFileSync(file, html)
    }
  }
}

const entry = resolveEntry()

function resolveBackendPort(): string {
  const addr = configValue('server', 'addr')
  if (addr) {
    const port = addr.slice(addr.lastIndexOf(':') + 1)
    if (/^\d+$/.test(port)) return port
  }
  const port = configValue('server', 'port')
  return /^\d+$/.test(port) ? port : '8080'
}

// 开发代理的后端端口与 Go 服务保持一致，读取 config.yaml 的 server 配置，默认 8080。
const backendTarget = `http://127.0.0.1:${resolveBackendPort()}`

// 只代理当前门禁入口下的接口；裸 /api 由入口 guard 直接返回 JSON 404。
function escapeRegExp(raw: string): string {
  return raw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}
const apiProxyPattern = entry ? `^/${escapeRegExp(entry)}/api(?:/|$)` : ''

// formatVersion 把 RFC3339 构建时刻格式化为 2026.12.03-101530。
// 版本号取时间字符串里的本地墙上时间（不再换算成 UTC），
// 与 scripts/version.sh 保持一致；无法解析时返回空串。
function formatVersion(raw: string): string {
  const match = raw.trim().match(/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|[+-]\d{2}:\d{2})$/)
  if (!match) return ''
  const [, year, month, day, hour, minute, second] = match
  return `${year}.${month}.${day}-${hour}${minute}${second}`
}

// localBuildTime 返回当前本地时间的 RFC3339 表示（含时区偏移），
// 用于单独执行 npm run build、没有 BUILD_TIME 时的版本号回退。
function localBuildTime(): string {
  const now = new Date()
  const pad = (value: number): string => String(value).padStart(2, '0')
  const offset = -now.getTimezoneOffset()
  const sign = offset >= 0 ? '+' : '-'
  const abs = Math.abs(offset)
  return (
    `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}` +
    `T${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}` +
    `${sign}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`
  )
}

// 前端展示的版本号与后端 -ldflags 注入的值同源，并使用与 scripts/version.sh 相同的日期时间格式：
// 优先使用构建环境传入的 LACTSSL_LITE_VERSION；单独执行 npm run build 时没有该变量，
// 则按构建时刻（BUILD_TIME，缺省取当前本地时间）生成；格式无法解析时回退 dev。
function resolveVersion(): string {
  const fromEnv = process.env.LACTSSL_LITE_VERSION?.trim().replace(/^v/, '')
  if (fromEnv) return fromEnv
  return formatVersion(process.env.BUILD_TIME?.trim() || localBuildTime()) || 'dev'
}

// 生产环境由 Go 服务直接托管 dist，开发时把接口请求代理到后端。
export default defineConfig({
  plugins: [
    vue({
      // 生产构建不保留模板注释，避免注释进入 go:embed 的前端资源。
      template: { compilerOptions: { comments: false } }
    }),
    // Element Plus 按需引入：只打包模板中实际使用的组件 JS，
    // 替代 main.ts 中全量 import ElementPlus 与全量图标注册。
    // 样式由 main.ts 统一引入整份 CSS，避免路由 chunk 的样式顺序
    // 晚于 styles.css 而覆盖全局定制。
    Components({
      dts: false,
      dirs: [],
      // 显式开启指令解析，保证 v-loading 等 Element Plus 指令按需引入。
      directives: true,
      resolvers: [ElementPlusResolver({ importStyle: false })]
    }),
    entryGuardPlugin(entry),
    stripCommentsPlugin()
  ],
  define: {
    __LACTSSL_LITE_VERSION__: JSON.stringify(resolveVersion())
  },
  base: '/',
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    // Vite 8 默认使用 oxc 压缩 JS、lightningcss 压缩 CSS；
    // 两者在压缩模式下都会丢弃依赖（如 Element Plus）的 /*! ... */ 法律声明注释，
    // 避免这些注释随 go:embed 进入发布二进制。
    sourcemap: false,
    chunkSizeWarningLimit: 1600
  },
  server: {
    host: '0.0.0.0',
    port: 5173,
    proxy: {
      // 仅代理 /<entry>/api；未解析到入口时不注册该代理。
      ...(entry
        ? {
            [apiProxyPattern]: {
              target: backendTarget,
              // 保留浏览器原始 Host：后端的同源校验会比对 Origin 与 Host，
              // 改写为 127.0.0.1:8080 会让局域网/非回环访问被误判为跨站。
              changeOrigin: false
            }
          }
        : {}),
      // 开发时让浏览器地址（:5173）也能访问 ACME 端点；保留原始 Host，
      // 使后端返回的 directory 地址与浏览器地址一致。
      '^/acme/': {
        target: backendTarget,
        changeOrigin: false
      },
      '^/pki/': {
        target: backendTarget,
        changeOrigin: false
      }
    }
  }
})
