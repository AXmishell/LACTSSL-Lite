package api

import (
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"lactssl/internal/ratelimit"
)

// publicAPIRoutes 是允许匿名访问的接口。新增接口默认需要认证，
// 只有显式登记到这里的接口才会跳过登录会话校验。
// 这些入口依赖 originGuard（登录、初始化）或一次性初始化令牌。
var publicAPIRoutes = map[string]bool{
	"GET /api/setup/status":               true,
	"POST /api/setup":                     true,
	"POST /api/setup/restore":             true,
	"POST /api/auth/login":                true,
	"POST /api/auth/logout":               true,
	"GET /api/auth/passkey/available":     true,
	"POST /api/auth/passkey/login/begin":  true,
	"POST /api/auth/passkey/login/finish": true,
	// 数据库加密状态与解锁/恢复必须匿名可用：重启后会话可能仍有效，
	// 但 TOTP 密钥与敏感数据在解锁前无法读取，登录流程无法完成。
	"GET /api/crypto/status":   true,
	"POST /api/crypto/unlock":  true,
	"POST /api/crypto/recover": true,
}

// normalizeAPIPath 把 /<entry>/api 路由模板归一成 /api，
// 使匿名白名单的 key 与运行时入口无关。
func normalizeAPIPath(route string) string {
	return strings.Replace(route, "/:entry/api", "/api", 1)
}

// apiRouteKey 返回用于查表的「方法 + 路由模板」。
func apiRouteKey(c *gin.Context) string {
	return c.Request.Method + " " + normalizeAPIPath(c.FullPath())
}

func isPublicAPIRoute(c *gin.Context) bool {
	return publicAPIRoutes[apiRouteKey(c)]
}

// defaultAuth 是 /<entry>/api 的默认认证层：未登记为匿名接口的路由一律要求
// 登录会话，新增接口不会因为忘记挂中间件而裸奔。
func (s *Server) defaultAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if isPublicAPIRoute(c) {
			c.Next()
			return
		}
		if !s.authenticate(c) {
			return
		}
		// 数据库加密已初始化但当前进程未解锁时，除解锁/恢复与少量状态接口外
		// 一律返回 423，避免敏感数据在锁定状态下被读取或写入。
		if s.databaseLocked() && !lockedStateAllowedRoutes[apiRouteKey(c)] {
			failKey(c, http.StatusLocked, "api.error.database_locked")
			return
		}
		c.Next()
	}
}

// csrfGuard 对非匿名接口的状态变更请求默认校验双提交 CSRF。
// 匿名入口（登录、初始化等）由 originGuard 防御登录 CSRF；
// 退出登录在处理器内部单独校验。
func (s *Server) csrfGuard() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !requiresCSRF(c.Request.Method) || isPublicAPIRoute(c) {
			c.Next()
			return
		}
		token := s.sessionToken(c)
		if token == "" {
			// 无凭据请求交给 defaultAuth 统一返回 401，避免把认证失败伪装成 CSRF 错误。
			c.Next()
			return
		}
		if !s.validCSRF(c) {
			s.logger().Warn("csrf validation failed",
				"request_id", c.GetString(requestIDKey),
				"path", s.logPath(c),
				"header_present", strings.TrimSpace(c.GetHeader(csrfHeaderName)) != "",
				"legacy_cookie", cookiePresent(c, csrfCookieName),
				"host_cookie", cookiePresent(c, hostCookiePrefix+csrfCookieName),
				"sec_fetch_site", c.GetHeader("Sec-Fetch-Site"),
				"origin", c.GetHeader("Origin"),
				"host", c.Request.Host,
			)
			failKey(c, http.StatusForbidden, "api.error.unauthorized")
			return
		}
		c.Next()
	}
}

// apiRateLimit 是 /<entry>/api 的默认限流层：所有请求先过按 IP 的总量配额，
// 完全未携带凭据的请求再叠加更严格的匿名配额。错误入口的请求会在
// entryMiddleware 中提前拒绝，登录接口在处理器内还有更严格的 IP 与账户维度限流。
func (s *Server) apiRateLimit() gin.HandlerFunc {
	return func(c *gin.Context) {
		if allowed, wait := s.allow(ratelimit.APIIP, "api-ip:"+s.clientRateKey(c)); !allowed {
			rateLimited(c, wait)
			return
		}
		if s.sessionToken(c) == "" {
			if allowed, wait := s.allow(ratelimit.APIAnonymous, "anon-api:"+s.clientRateKey(c)); !allowed {
				rateLimited(c, wait)
				return
			}
		}
		c.Next()
	}
}

// cookiePresent 判断请求是否携带指定名称的 Cookie，仅用于诊断日志，不输出值。
func cookiePresent(c *gin.Context, name string) bool {
	value, err := c.Cookie(name)
	return err == nil && value != ""
}

// entryMiddleware 校验 /<entry>/api 中的入口：入口错误时拒绝执行，
// 并对失败尝试做宽松限流，防止扫描器通过接口路径暴力枚举入口。
func (s *Server) entryMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if subtle.ConstantTimeCompare([]byte(c.Param("entry")), []byte(s.Entry())) == 1 {
			c.Next()
			return
		}
		if allowed, wait := s.allow(ratelimit.Entry, "entry:"+s.clientRateKey(c)); !allowed {
			rateLimited(c, wait)
			return
		}
		failKey(c, http.StatusNotFound, "api.error.page_not_found")
	}
}
