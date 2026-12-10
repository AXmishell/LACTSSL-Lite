// Package api 提供 HTTP 接口与前端静态资源服务。
package api

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/gin-gonic/gin"

	"lactssl/internal/auth"
	"lactssl/internal/backup"
	"lactssl/internal/i18n"
	"lactssl/internal/keyring"
	"lactssl/internal/model"
	"lactssl/internal/paneltls"
	pluginapi "lactssl/internal/plugin"
	"lactssl/internal/ratelimit"
	"lactssl/internal/service"
	"lactssl/internal/store"
)

// Server 持有接口层依赖。
type Server struct {
	Store   *store.Store
	Auth    *auth.Manager
	Manager *service.Manager
	// Tasks 负责任务配置校验、规范化与调度时间计算。
	Tasks  *service.TaskService
	Backup *backup.Manager
	WebFS  fs.FS
	// Keys 是 v2 数据库加密密钥环。为 nil 时保持旧版兼容模式（测试/嵌入式），
	// 由 main 在启动时注入；nil 不会触发锁定门禁。
	Keys *keyring.Vault
	// cryptoMigrationMu 避免解锁/恢复/初始化同时触发多轮敏感字段迁移。
	cryptoMigrationMu sync.Mutex
	// assetETags 缓存未带指纹静态资源的内容摘要 ETag，避免每次请求重复计算。
	assetETags sync.Map
	// clientIPPref 是设置页保存的来源偏好。
	clientIPPref atomic.Value
	// clientIPHops 是设置页保存的信任代理层数。
	clientIPHops atomic.Value
	// BuiltinPluginsEnabled 控制是否注册编译进主程序的官方插件实现。
	// 测试或只使用上传插件的构建可以关闭；生产由 main 注入。
	BuiltinPluginsEnabled bool
	// PluginsEnabled 与插件目录/限制由 main 从配置注入。
	PluginsEnabled bool
	PluginDir      string
	// PluginSandbox 仅作用于上传/外部的 DNS Lua 插件进程，内置实现不走沙箱。
	PluginSandbox       string
	PluginMemoryLimitMB int
	PluginTimeout       time.Duration
	PluginMaxOutputKB   int
	// DeployPlugins* 是证书部署插件配置，同样由 main 注入。
	DeployPluginsEnabled bool
	DeployPluginDir      string
	// DeployPluginSandbox 仅作用于上传/外部的部署 Lua 插件进程。
	DeployPluginSandbox       string
	DeployPluginMemoryLimitMB int
	DeployPluginTimeout       time.Duration
	DeployPluginMaxOutputKB   int
	// NotifyPlugins* 是通知插件配置，同样由 main 注入。
	NotifyPluginsEnabled bool
	NotifyPluginDir      string
	// NotifyPluginSandbox 仅作用于上传/外部的通知 Lua 插件进程。
	NotifyPluginSandbox       string
	NotifyPluginMemoryLimitMB int
	NotifyPluginTimeout       time.Duration
	NotifyPluginMaxOutputKB   int
	// Restart 由 main 注入，用于在恢复备份后触发优雅退出，让进程管理器拉起新进程。
	Restart func()
	// PanelTLS 管理面板自身 HTTPS 证书；由 main 在数据库就绪后注入。
	PanelTLS *paneltls.Manager
	// ConfigTLSCert 记录 config.yaml 中 server.tls.cert，非空时设置页不允许修改面板证书。
	ConfigTLSCert string
	// ReloadHTTP 由 main 注入，用于在面板 HTTPS 开关变化后原地重建监听器。
	ReloadHTTP func()
	// AccessLog 控制是否记录 HTTP 访问日志；Logger 由 main 注入进程 logger。
	AccessLog bool
	Logger    *slog.Logger
	// SystemLogEnabled 表示是否仍在把进程日志写入数据库。
	SystemLogEnabled bool
	entry            atomic.Value
	// setupToken 是首次初始化使用的一次性令牌。生产进程由 main 在启动时设置；
	// 为空时默认 fail-closed，只有测试/嵌入式调用可显式打开 AllowInsecureSetup。
	setupToken atomic.Value
	// AllowInsecureSetup 仅用于测试/嵌入式场景：未配置 setup token 时仍允许
	// 初始化。生产入口不得设置该字段。
	AllowInsecureSetup bool
	// AllowLoopbackOrigin 仅由本地开发脚本通过 LACTSSL_LITE_DEV_ORIGIN=1 开启，
	// 允许 Vite (:5173) 到后端 (:8080) 的跨端口同源请求。生产默认关闭。
	AllowLoopbackOrigin bool
	// setupMu 串行化初始化和恢复，避免匿名恢复与管理员首次创建账户之间的
	// 检查-写入竞态。
	setupMu sync.Mutex
	// reauthMu 串行化同一时刻的再认证校验，避免并发请求重复执行密码校验，
	// 并保证提权有效期先落库再释放。
	reauthMu sync.Mutex
	limiter  *rateLimiter
	// unlockGuard 在单 IP 限流之外做进程级失败退避，抵御多 IP 分布式口令爆破。
	unlockGuard *unlockGuard
	// unlockSlots 是进程级解锁并发上限，避免多 IP 并发请求同时执行 Argon2id
	// 耗尽内存与 CPU。
	unlockSlots *concurrencyLimiter
	// RateLimits 是各接口的限流阈值，零值表示全部使用内置默认值。
	// 运行配置允许在线调整规则，读取时必须持锁。
	RateLimits  ratelimit.Config
	rateLimitMu sync.RWMutex
	startedAt   time.Time

	// taskMu 串行化任务更新与批量启用/停用，避免“检查时任务 A、写入时任务 B”
	// 的授权竞态。任务执行改用授权时快照，不依赖该锁。
	taskMu sync.Mutex

	// databaseVacuumMu 串行化数据库空间回收，避免多个请求同时执行 VACUUM
	// 长时间占住唯一连接。
	databaseVacuumMu sync.Mutex

	// whitelistOnce / pluginWhitelists 保存三类插件条目启用白名单。
	// 白名单读写已收口到 lactssl/internal/plugin（实现在
	// internal/plugin/internal/whitelist），Server 只保留访问入口。
	whitelistOnce    sync.Once
	pluginWhitelists *pluginWhitelists

	// pluginManagerOnce / pluginManager 持有插件发现结果与发现锁。
	pluginManagerOnce sync.Once
	pluginManager     *pluginapi.Manager

	// 插件仓库索引缓存：启动后后台同步远程索引，失败时下次请求重新拉取。
	pluginRepoMu          sync.RWMutex
	pluginRepoSyncMu      sync.Mutex
	pluginRepoIndex       pluginapi.RepoIndex
	pluginRepoIndexURL    string
	pluginRepoIndexLoaded bool

	// pluginUploadMu 串行化插件上传/安装，避免并发写入同名文件或交错触发热加载。
	pluginUploadMu sync.Mutex

	// passkeyCeremonies 暂存 WebAuthn 注册/登录的挑战数据。
	passkeyMu         sync.Mutex
	passkeyCeremonies map[string]passkeyCeremony
}

// New 创建 API 服务。limits 可选，用于覆盖内置限流阈值。
func New(st *store.Store, a *auth.Manager, mgr *service.Manager, entry string, webFS fs.FS, limits ...ratelimit.Config) *Server {
	rateLimits := ratelimit.DefaultConfig()
	if len(limits) > 0 {
		rateLimits = limits[0]
	}
	s := &Server{
		Store:             st,
		Auth:              a,
		Manager:           mgr,
		Tasks:             service.NewTaskService(st, mgr),
		WebFS:             webFS,
		RateLimits:        rateLimits,
		limiter:           newRateLimiter(rateLimits.MaxKeys),
		unlockGuard:       newUnlockGuard(),
		unlockSlots:       newConcurrencyLimiter(maxConcurrentCryptoUnlocks),
		startedAt:         time.Now(),
		passkeyCeremonies: make(map[string]passkeyCeremony),
	}
	s.entry.Store(entry)
	s.whitelistServices()
	return s
}

// allow 按命名规则对 key 做限流；规则缺失时使用内置默认值。
func (s *Server) allow(rule, key string) (bool, time.Duration) {
	s.rateLimitMu.RLock()
	r := s.RateLimits.For(rule)
	s.rateLimitMu.RUnlock()
	return s.limiter.Allow(key, r.Max, r.Window)
}

// SetRateLimits 在线替换限流规则。max_keys 变化会重建内存限流器，
// 调用方应把该变更标记为需要重启，避免静默清空现有桶。
func (s *Server) SetRateLimits(cfg ratelimit.Config) {
	s.rateLimitMu.Lock()
	s.RateLimits = cfg
	s.rateLimitMu.Unlock()
}

// RateLimitsSnapshot 返回当前限流配置的副本，供运行配置页展示。
func (s *Server) RateLimitsSnapshot() ratelimit.Config {
	s.rateLimitMu.RLock()
	defer s.rateLimitMu.RUnlock()
	rules := make(map[string]ratelimit.Rule, len(s.RateLimits.Rules))
	for name, rule := range s.RateLimits.Rules {
		rules[name] = rule
	}
	return ratelimit.Config{MaxKeys: s.RateLimits.MaxKeys, Rules: rules}
}

// Entry 返回当前门禁入口。
func (s *Server) Entry() string {
	return s.entry.Load().(string)
}

// SetEntry 更新门禁入口。
func (s *Server) SetEntry(entry string) {
	s.entry.Store(entry)
}

const setupTokenHeader = "X-LACTSSL-Lite-SETUP-TOKEN" // #nosec G101 -- 初始化令牌 HTTP 头名称，非凭据

// SetSetupToken 设置首次初始化使用的一次性令牌。初始化成功后调用方应清空。
func (s *Server) SetSetupToken(token string) {
	s.setupToken.Store(token)
}

// SetupToken 返回当前初始化令牌，仅用于启动日志输出。
func (s *Server) SetupToken() string {
	value, _ := s.setupToken.Load().(string)
	return value
}

// requireSetupToken 校验初始化令牌。未配置令牌时保持旧测试/嵌入式调用可用；
// 生产入口在 main 中始终会在系统未初始化时设置随机令牌。
func (s *Server) requireSetupToken(c *gin.Context) bool {
	expected := s.SetupToken()
	if expected == "" {
		if s.AllowInsecureSetup {
			return true
		}
		// fail-closed：用户表被清空但启动时没有生成令牌（例如运行期清空）
		// 也不能让匿名请求重新创建管理员。
		failKey(c, http.StatusServiceUnavailable, "api.error.setup_token_invalid")
		return false
	}
	provided := strings.TrimSpace(c.GetHeader(setupTokenHeader))
	if subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1 {
		return true
	}
	failKey(c, http.StatusForbidden, "api.error.setup_token_invalid")
	return false
}

// Router 构建 Gin 路由。
func (s *Server) Router() *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.RedirectTrailingSlash = false
	r.RedirectFixedPath = false
	// 客户端 IP 统一由 resolveClientIP 解析；关闭 Gin 自带的代理头信任，
	// 避免 c.ClientIP() 与统一解析器产生两套语义。
	_ = r.SetTrustedProxies(nil)
	// 访问日志必须包在 recovery 外层，panic 被恢复并写入 500 后才能记录到正确状态码。
	// resolveClientIP 必须在访问日志之前执行，日志才能读到已解析的客户端 IP。
	r.Use(s.requestID(), s.resolveClientIP(), s.accessLog(), s.recovery(), s.bodyLimit(), s.localeMiddleware(), s.securityHeaders(), s.cors())

	// 接口统一挂在门禁入口下（/<entry>/api），入口由 s.Entry() 在运行时解析。
	// 安全链按“入口校验 → 来源校验 → 匿名限流 → CSRF → 默认认证”执行：
	// 未登记到匿名白名单的接口一律要求登录会话。
	api := r.Group("/:entry/api")
	api.Use(s.entryMiddleware(), s.originGuard(), s.apiRateLimit(), s.csrfGuard(), s.defaultAuth())
	s.registerAPI(api)

	r.NoRoute(s.serveSPA)
	return r
}

// registerAPI 注册全部管理接口。调用方负责挂载入口校验、认证与限流中间件，
// 接口只暴露在 /<entry>/api 下。
func (s *Server) registerAPI(g *gin.RouterGroup) {
	g.GET("/setup/status", s.setupStatus)
	g.POST("/setup", s.handleSetup)
	g.POST("/setup/restore", s.handleSetupRestore)
	g.POST("/auth/login", s.handleLogin)
	g.POST("/auth/logout", s.handleLogout)
	g.POST("/auth/reauth", s.handleReauth)
	g.GET("/auth/passkey/available", s.handlePasskeyAvailability)
	g.POST("/auth/passkey/login/begin", s.handlePasskeyLoginBegin)
	g.POST("/auth/passkey/login/finish", s.handlePasskeyLoginFinish)
	g.GET("/auth/me", s.handleMe)
	g.POST("/auth/change-password", s.handleChangePassword)
	g.POST("/auth/change-email", s.handleChangeEmail)
	g.POST("/auth/totp/setup", s.handleTOTPSetup)
	g.POST("/auth/totp/enable", s.handleTOTPEnable)
	g.POST("/auth/totp/disable", s.handleTOTPDisable)
	g.GET("/auth/passkeys", s.listPasskeys)
	g.POST("/auth/passkeys/register/begin", s.handlePasskeyRegisterBegin)
	g.POST("/auth/passkeys/register/finish", s.handlePasskeyRegisterFinish)
	g.POST("/auth/passkeys/:id/delete", s.handlePasskeyDelete)
	g.GET("/sessions", s.listSessions)
	g.DELETE("/sessions/:id", s.revokeSession)
	g.POST("/sessions/revoke-others", s.revokeOtherSessions)
	g.GET("/meta", s.handleMeta)
	g.GET("/status", s.handleStatus)
	g.GET("/plugins", s.listPlugins)
	g.GET("/plugins/icons", s.listPluginIcons)
	g.GET("/plugins/repository", s.listPluginRepository)
	g.PUT("/plugins/repository", s.updatePluginRepository)
	g.POST("/plugins/repository/install", s.installPluginRepository)
	g.POST("/plugins/rescan", s.rescanPlugins)
	g.POST("/plugins/upload", s.uploadPlugin)
	g.DELETE("/plugins/files/:kind/:file", s.deletePluginFile)
	g.PUT("/plugins/files/:kind/:file", s.setPluginFileEnabled)
	g.PUT("/plugins/providers", s.setPluginProvidersEnabled)
	g.PUT("/plugins/providers/:id", s.setPluginProviderEnabled)
	g.PUT("/plugins/deployers", s.setDeployPluginDeployersEnabled)
	g.PUT("/plugins/deployers/:id", s.setDeployPluginDeployerEnabled)
	g.PUT("/plugins/notify-channels", s.setNotifyPluginChannelsEnabled)
	g.PUT("/plugins/notify-channels/:id", s.setNotifyPluginChannelEnabled)
	g.GET("/dashboard", s.handleDashboard)
	g.GET("/ca-configs", s.caConfigs)
	g.PUT("/ca-configs/:value", s.updateCAConfig)
	g.POST("/ca-configs/:value/register", s.registerCAConfig)
	g.GET("/acme-cas", s.listACMECAs)
	g.POST("/acme-cas", s.createACMECA)
	g.PUT("/acme-cas/:id", s.updateACMECA)
	g.POST("/acme-cas/:id/register", s.registerACMECA)
	g.DELETE("/acme-cas/:id", s.deleteACMECA)
	g.GET("/ca-pools", s.listCAPools)
	g.POST("/ca-pools", s.createCAPool)
	g.PUT("/ca-pools/:id", s.updateCAPool)
	g.DELETE("/ca-pools/:id", s.deleteCAPool)
	g.GET("/ca-rate-limits", s.listCARateLimits)
	g.POST("/ca-rate-limits", s.createCARateLimit)
	g.PUT("/ca-rate-limits/:id", s.updateCARateLimit)
	g.DELETE("/ca-rate-limits/:id", s.deleteCARateLimit)
	g.GET("/ca-rate-limits/suggestions", s.listCARateLimitSuggestions)
	g.POST("/ca-rate-limits/intelligent", s.setCARateLimitIntelligent)
	g.POST("/ca-rate-limits/import-official", s.importOfficialCARateLimits)
	g.POST("/ca-rate-limits/observations/:id/accept", s.acceptCARateLimitObservation)
	g.POST("/ca-rate-limits/observations/:id/dismiss", s.dismissCARateLimitObservation)
	g.GET("/private-cas", s.listPrivateCAs)
	g.POST("/private-cas", s.createPrivateCA)
	g.POST("/private-cas/import", s.importPrivateCA)
	g.PUT("/private-cas/:id", s.updatePrivateCA)
	g.GET("/private-cas/:id/download", s.downloadPrivateCA)
	g.DELETE("/private-cas/:id", s.deletePrivateCA)
	// 系统 TLS 信任链：导入的 CA 公钥用于目标凭据、通知与监控的 TLS 校验。
	g.GET("/trusted-cas", s.listTrustedCAs)
	g.GET("/trusted-cas/bundle", s.downloadTrustBundle)
	g.POST("/trusted-cas/import", s.importTrustedCA)
	g.DELETE("/trusted-cas/:id", s.deleteTrustedCA)
	g.GET("/dns-accounts", s.listDNSAccounts)
	g.POST("/dns-accounts/resolve", s.resolveDNSAccounts)
	g.POST("/dns-accounts", s.createDNSAccount)
	g.POST("/dns-accounts/:id/verify", s.verifyDNSAccount)
	g.GET("/dns-accounts/:id/zones", s.listDNSAccountZones)
	g.PUT("/dns-accounts/:id/zones", s.replaceDNSAccountZones)
	g.PUT("/dns-accounts/:id", s.updateDNSAccount)
	g.DELETE("/dns-accounts/:id", s.deleteDNSAccount)
	g.GET("/deploy-accounts", s.listDeployAccounts)
	g.POST("/deploy-accounts", s.createDeployAccount)
	// 无凭据目标（local）的部署参数验证，不写入 deploy_accounts。
	g.POST("/deploy/verify", s.verifyDeployTarget)
	g.POST("/deploy-accounts/:id/verify", s.verifyDeployAccount)
	g.POST("/deploy-accounts/:id/options", s.listDeployAccountOptions)
	g.POST("/deploy-accounts/:id/match", s.matchDeployAccountObjects)
	g.PUT("/deploy-accounts/:id", s.updateDeployAccount)
	g.DELETE("/deploy-accounts/:id", s.deleteDeployAccount)
	g.GET("/tasks", s.listTasks)
	g.POST("/tasks", s.createTask)
	g.POST("/tasks/target-flow/preview", s.previewTargetFlow)
	g.POST("/tasks/target-flow/plan", s.planTargetFlow)
	g.PUT("/tasks/:id", s.updateTask)
	g.DELETE("/tasks/:id", s.deleteTask)
	g.POST("/tasks/:id/run", s.runTask)
	g.POST("/tasks/:id/stop", s.stopTask)
	g.GET("/tasks/:id/zotrus", s.getZotrusOrder)
	g.POST("/tasks/:id/zotrus/continue", s.continueZotrusTask)
	g.POST("/tasks/:id/zotrus/reset", s.resetZotrusTask)
	g.POST("/tasks/batch/run", s.batchRunTasks)
	g.POST("/tasks/batch/stop", s.batchStopTasks)
	g.POST("/tasks/batch/enabled", s.batchSetTasksEnabled)
	g.GET("/tasks/:id/logs", s.taskLogs)
	g.DELETE("/tasks/:id/logs", s.clearTaskLogs)
	g.GET("/certificates", s.listCertificates)
	g.POST("/certificates/cleanup", s.cleanupCertificates)
	g.POST("/certificates/batch/deploy", s.batchDeployCertificates)
	g.GET("/certificates/:id", s.getCertificate)
	g.GET("/certificates/:id/analysis", s.analyzeCertificate)
	g.GET("/certificates/:id/download", s.downloadCertificate)
	g.GET("/certificates/:id/pem", s.getCertificatePEM)
	g.POST("/certificates/:id/deploy", s.deployCertificate)
	g.DELETE("/certificates/:id", s.deleteCertificate)
	g.GET("/deployments", s.listDeployments)
	g.DELETE("/deployments", s.clearDeployments)
	g.GET("/monitors", s.listMonitors)
	g.POST("/monitors", s.createMonitor)
	g.PUT("/monitors/:id", s.updateMonitor)
	g.DELETE("/monitors/:id", s.deleteMonitor)
	g.POST("/monitors/:id/check", s.checkMonitor)
	g.GET("/monitors/:id/detail", s.getMonitorDetail)
	g.GET("/logs", s.listLogs)
	g.GET("/logs/export", s.exportLogs)
	g.DELETE("/logs", s.clearLogs)
	g.GET("/system-logs", s.listSystemLogs)
	g.GET("/system-logs/export", s.exportSystemLogs)
	g.DELETE("/system-logs", s.clearSystemLogs)
	g.GET("/settings", s.getSettings)
	g.PUT("/settings", s.updateSettings)
	// 运行配置：限流、插件、系统日志与会话策略已迁移到 settings 表。
	g.GET("/settings/config", s.getRuntimeConfig)
	g.PUT("/settings/config", s.updateRuntimeConfig)
	// 面板自身的 HTTPS 证书与业务证书分开管理。
	g.GET("/panel-tls", s.getPanelTLS)
	g.PUT("/panel-tls/manual", s.updatePanelTLSManual)
	g.POST("/panel-tls/acme/issue", s.issuePanelTLSACME)
	g.PUT("/panel-tls/enabled", s.setPanelTLSEnabled)
	g.GET("/settings/backup", s.backupInfo)
	g.POST("/settings/backup/download", s.downloadBackup)
	g.POST("/settings/backup/restore", s.restoreBackup)
	// 数据优化：查看 SQLite 页统计并按需执行 VACUUM 回收空闲页。
	g.GET("/database/stats", s.databaseStats)
	g.POST("/database/vacuum", s.vacuumDatabase)
	g.POST("/settings/test-mail", s.testMail)
	g.POST("/settings/test-channel", s.testChannel)
	g.POST("/settings/test-security-notify", s.testSecurityNotify)
	g.GET("/security/events", s.listSecurityEvents)
	g.POST("/security/entry", s.changeEntry)
	// 数据库加密：状态/解锁/恢复公开，初始化与口令管理需要登录会话。
	g.GET("/crypto/status", s.cryptoStatus)
	g.POST("/crypto/unlock", s.cryptoUnlock)
	g.POST("/crypto/recover", s.cryptoRecover)
	g.POST("/crypto/initialize", s.cryptoInitialize)
	g.POST("/crypto/change-passphrase", s.cryptoChangePassphrase)
}

// localeMiddleware 根据请求头协商语言，供所有失败消息与持久化消息渲染使用。
func (s *Server) localeMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Set(i18n.ContextKey, i18n.FromRequest(c.Request))
		c.Next()
	}
}

// maxJSONBodySize 限制普通接口的请求体大小，备份恢复接口单独放宽。
const maxJSONBodySize int64 = 2 << 20

// bodyLimit 防止超大请求体占用内存；备份恢复使用独立的大小限制。
func (s *Server) bodyLimit() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !isLargeUploadPath(c.Request.URL.Path) {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxJSONBodySize)
		}
		c.Next()
	}
}

// isLargeUploadPath 判断是否为允许大文件上传的接口。
func isLargeUploadPath(path string) bool {
	return strings.HasSuffix(path, "/settings/backup/restore") ||
		strings.HasSuffix(path, "/setup/restore") ||
		strings.HasSuffix(path, "/plugins/upload")
}

const cspNonceKey = "lactssl.csp_nonce"

// cspNonce 生成每次请求唯一的 CSP nonce，用于放行注入的门禁入口脚本。
func cspNonce() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		// 极端情况下退回空 nonce：内联脚本会被 CSP 拦截，但不会降级为允许任意内联脚本。
		return ""
	}
	return base64.RawStdEncoding.EncodeToString(buf)
}

// securityHeaders 添加基础安全响应头。
func (s *Server) securityHeaders() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("Referrer-Policy", "same-origin")
		c.Header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		nonce := cspNonce()
		c.Set(cspNonceKey, nonce)
		c.Header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'nonce-"+nonce+"'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
		if s.sessionCookieSecure(c) {
			c.Header("Strict-Transport-Security", "max-age=31536000")
		}
		// 接口响应和页面包含登录态与门禁入口，默认禁止缓存；静态资源会覆盖此值。
		c.Header("Cache-Control", "no-store")
		c.Next()
	}
}

// cors 不再反射任意 Origin。前后端同源部署（开发环境由 Vite 代理），
// 反射 Origin 并允许 credentials 会让 Cookie 会话暴露在跨站请求下。
func (s *Server) cors() gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		c.Next()
	}
}

// originGuard 对未认证的状态变更接口做来源校验，阻止跨站登录/初始化/重置请求。
// 不携带 Origin 的非浏览器客户端仍然允许，但浏览器跨站请求会被拒绝。
func (s *Server) originGuard() gin.HandlerFunc {
	return func(c *gin.Context) {
		switch c.Request.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			if !s.sameOrigin(c) {
				s.logger().Warn("origin validation failed",
					"request_id", c.GetString(requestIDKey),
					"path", s.logPath(c),
					"sec_fetch_site", c.GetHeader("Sec-Fetch-Site"),
					"origin", c.GetHeader("Origin"),
					"host", c.Request.Host,
					"remote", c.Request.RemoteAddr,
				)
				failKey(c, http.StatusForbidden, "api.error.unauthorized")
				return
			}
		}
		c.Next()
	}
}

func (s *Server) sameOrigin(c *gin.Context) bool {
	origin := strings.TrimSpace(c.GetHeader("Origin"))
	if origin == "" {
		return !strings.EqualFold(strings.TrimSpace(c.GetHeader("Sec-Fetch-Site")), "cross-site")
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return false
	}
	// 浏览器禁止脚本伪造 Sec-Fetch-Site；same-origin 可覆盖反向代理改写 Host 的场景。
	if strings.EqualFold(strings.TrimSpace(c.GetHeader("Sec-Fetch-Site")), "same-origin") {
		return true
	}
	// 开发模式下浏览器在 :5173，而 Vite 把接口代理到 :8080；仅当显式开启
	// LACTSSL_LITE_DEV_ORIGIN 且双方都在本机回环时放行。生产默认关闭。
	if s.AllowLoopbackOrigin && isLoopbackRemoteAddr(c.Request.RemoteAddr) && isLoopbackHost(parsed.Host) {
		return true
	}
	allowed := map[string]bool{}
	addHost := func(host string) {
		host = strings.TrimSpace(host)
		if host == "" {
			return
		}
		allowed[strings.ToLower(host)] = true
		allowed[normalizeOriginHost(host)] = true
	}
	addHost(c.Request.Host)
	if publicURL := s.resolvedPublicURL(); publicURL != "" {
		if public, err := url.Parse(publicURL); err == nil && public.Host != "" {
			addHost(public.Host)
		}
	}
	// 反向代理改写的 Host 不再通过 X-Forwarded-Host 采信，避免同源校验被请求头影响。
	return allowed[normalizeOriginHost(parsed.Host)]
}

// normalizeOriginHost 去掉默认端口，避免 Origin 与 Host 的写法差异导致同源误判。
func normalizeOriginHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ":80")
	host = strings.TrimSuffix(host, ":443")
	return host
}

// clientRateKey 返回用于限流的客户端标识，IPv6 归并到 /64，防止轮换地址绕过。
func (s *Server) clientRateKey(c *gin.Context) string {
	return normalizeRateIP(s.clientIP(c))
}

func normalizeRateIP(raw string) string {
	ip := net.ParseIP(raw)
	if ip == nil {
		return raw
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// rateLimited 返回统一的 429 响应，并通过 Retry-After 告知客户端重试时间。
func rateLimited(c *gin.Context, wait time.Duration) {
	seconds := int(math.Ceil(wait.Seconds()))
	if seconds < 1 {
		seconds = 1
	}
	c.Header("Retry-After", strconv.Itoa(seconds))
	failKey(c, http.StatusTooManyRequests, "api.error.rate_limited")
}

// authenticate 校验会话 Cookie，成功后在上下文写入用户。
// 返回 false 表示已经写入错误响应并终止请求；CSRF 由 csrfGuard 统一处理。
func (s *Server) authenticate(c *gin.Context) bool {
	token := s.sessionToken(c)
	if token == "" {
		failKey(c, http.StatusUnauthorized, "api.error.unauthorized")
		return false
	}
	claims, err := s.Auth.Parse(token)
	if err != nil {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"success": false, "message": err.Error()})
		return false
	}
	// 旧版本/明文部署留下的无前缀 Cookie 可能与 __Host- Cookie 并存，
	// 浏览器会同时发送两者；这里清理被遮蔽的旧值，避免前端读到过期 CSRF。
	s.dropShadowedLegacyCookie(c, sessionCookieName, true)
	s.dropShadowedLegacyCookie(c, csrfCookieName, false)
	if csrf, err := s.readCookie(c, csrfCookieName); err != nil || len(csrf) != csrfTokenLength {
		expire := time.Now().Add(entryCookieTTL)
		if claims.ExpiresAt != nil {
			expire = claims.ExpiresAt.Time
		}
		s.setCSRFCookie(c, token, expire)
	}
	user, err := s.Store.GetUserByID(claims.UserID)
	if err != nil || user.TokenVersion != claims.Version {
		failKey(c, http.StatusUnauthorized, "api.error.session_expired")
		return false
	}
	sessionID, session, err := s.ensureSession(c, claims, token)
	switch {
	case errors.Is(err, errSessionIPChanged):
		// 强制退出类错误同时清理会话与 CSRF Cookie，避免浏览器反复携带已撤销会话。
		s.clearSessionCookie(c)
		s.clearCSRFCookie(c)
		failKey(c, http.StatusUnauthorized, "api.error.session_ip_changed")
		return false
	case errors.Is(err, errSessionConcurrentIP):
		s.clearSessionCookie(c)
		s.clearCSRFCookie(c)
		failKey(c, http.StatusUnauthorized, "api.error.session_ip_concurrent")
		return false
	case errors.Is(err, errSessionReplaced):
		s.clearSessionCookie(c)
		s.clearCSRFCookie(c)
		failKey(c, http.StatusUnauthorized, "api.error.session_replaced")
		return false
	case errors.Is(err, errSessionInvalid):
		failKey(c, http.StatusUnauthorized, "api.error.session_expired")
		return false
	case err != nil:
		failErr(c, http.StatusInternalServerError, err)
		return false
	}
	c.Set("user", user)
	c.Set("session_id", sessionID)
	c.Set("session_strong_auth", session.StrongAuth)
	if session.ReauthUntil != nil {
		c.Set(sessionReauthUntilKey, *session.ReauthUntil)
	}
	return true
}

func ok(c *gin.Context, data any) {
	c.JSON(http.StatusOK, gin.H{"success": true, "data": data})
}

// locale 返回当前请求语言。
func locale(c *gin.Context) i18n.Locale { return i18n.FromContext(c) }

// managerLocale 返回系统设置中保存的语言，用于邮件等后台任务。
func (s *Server) managerLocale() i18n.Locale {
	value, _ := s.Store.GetSetting("language")
	return i18n.Normalize(value)
}

// localize 渲染一条持久化消息。
func localize(c *gin.Context, text string) string { return i18n.Render(locale(c), text) }

func fail(c *gin.Context, status int, message string) {
	// 终止后续处理，避免认证或入口校验失败后仍执行目标接口。
	c.Abort()
	payload := gin.H{"success": false, "message": message}
	if id := c.GetString(requestIDKey); id != "" {
		payload["request_id"] = id
	}
	c.JSON(status, payload)
}

// failKey 返回带语义 key 的可翻译错误。
func failKey(c *gin.Context, status int, key string, pairs ...any) {
	params := map[string]any{}
	for i := 0; i+1 < len(pairs); i += 2 {
		name, ok := pairs[i].(string)
		if !ok {
			continue
		}
		value := pairs[i+1]
		// 错误参数可能来自底层网络/URL 解析，其中包含带 token 的仓库地址。
		// 在统一出口脱敏，避免 message 和结构化 params 同时泄露凭据。
		if text, ok := value.(string); ok {
			value = service.SanitizeErrorText(text)
		}
		params[name] = value
	}
	// 终止后续处理，避免认证或入口校验失败后仍执行目标接口。
	c.Abort()
	payload := gin.H{
		"success": false,
		"code":    key,
		"message": i18n.T(locale(c), key, params),
		"params":  params,
	}
	if id := c.GetString(requestIDKey); id != "" {
		payload["request_id"] = id
	}
	c.JSON(status, payload)
}

// failErr 优先使用可翻译错误，否则回退到错误原文。
// 非中文界面遇到尚未本地化的底层错误时返回通用提示并把原文写入进程日志，
// 避免英文界面混入中文错误；中文界面仍保留完整细节。
func failErr(c *gin.Context, status int, err error) {
	if localized, ok := err.(*i18n.Error); ok && localized.Key != "" {
		failKey(c, status, localized.Key, pairsOf(localized.ParamsFor(locale(c)))...)
		return
	}
	text := service.SanitizeErrorText(err.Error())
	if status >= http.StatusInternalServerError {
		slog.Default().Warn("服务端错误",
			"error", text,
			"request_id", c.GetString(requestIDKey),
			"path", c.FullPath(),
		)
		failKey(c, status, "api.error.operation_failed", "request_id", c.GetString(requestIDKey))
		return
	}
	if loc := locale(c); loc != i18n.ZhCN && containsCJK(text) {
		slog.Default().Warn("未本地化的错误",
			"error", text,
			"request_id", c.GetString(requestIDKey),
			"path", c.FullPath(),
		)
		failKey(c, status, "api.error.operation_failed", "request_id", c.GetString(requestIDKey))
		return
	}
	fail(c, status, text)
}

// containsCJK 判断文本是否包含中日韩统一表意文字。
func containsCJK(text string) bool {
	for _, r := range text {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func pairsOf(params map[string]any) []any {
	pairs := make([]any, 0, len(params)*2)
	for key, value := range params {
		pairs = append(pairs, key, value)
	}
	return pairs
}

// localizeLogs 渲染日志列表中的结构化消息。
func localizeLogs(c *gin.Context, list []model.LogEntry) []model.LogEntry {
	for index := range list {
		list[index].Message = localize(c, list[index].Message)
	}
	return list
}

// localizeTasks 渲染任务列表中的结构化消息。
func localizeTasks(c *gin.Context, list []model.Task) []model.Task {
	for index := range list {
		list[index].Message = localize(c, list[index].Message)
		if model.IsTargetFlow(list[index].FlowMode) {
			if result := list[index].TargetFlow.LastResult; result != nil {
				list[index].TargetFlowSummary = &model.TargetFlowSummary{
					SiteCount:  result.SiteCount,
					GroupCount: result.GroupCount,
					CertCount:  result.CertCount,
				}
			}
		}
	}
	return list
}

// serveSPA 返回前端单页应用。
// 访问门禁入口只做一次门禁：写入 30 天有效的门禁 Cookie 后把地址栏切到裸 /login。
// 登录页由门禁 Cookie 保护，控制台页面由会话 Cookie 保护，入口不再出现在地址栏中。
func (s *Server) serveSPA(c *gin.Context) {
	p := c.Request.URL.Path
	entry := s.Entry()

	// 带哈希名的前端资源不含敏感信息，始终公开。
	if strings.HasPrefix(p, "/assets/") {
		s.serveAsset(c, strings.TrimPrefix(p, "/"))
		return
	}
	if p == "/favicon.svg" || p == "/favicon.ico" || p == "/logo.svg" {
		s.serveAsset(c, strings.TrimPrefix(p, "/"))
		return
	}

	// 接口统一挂在入口下：未匹配到具体接口时返回 JSON，避免被 SPA fallback 吞成 index.html。
	if p == "/"+entry+"/api" || strings.HasPrefix(p, "/"+entry+"/api/") {
		failKey(c, http.StatusNotFound, "api.error.api_not_found")
		return
	}
	// 裸 /api 已不再是接口地址，仅作为兼容 404 显式返回 JSON，避免扫描器或
	// 旧前端把它当成页面。
	if p == "/api" || strings.HasPrefix(p, "/api/") {
		failKey(c, http.StatusNotFound, "api.error.api_not_found")
		return
	}

	// 访问门禁入口：写入门禁 Cookie，再跳转到裸登录页。
	if p == "/"+entry || p == "/"+entry+"/" {
		s.setEntryCookie(c)
		s.ensureDeviceCookie(c)
		c.Redirect(http.StatusFound, "/login")
		return
	}
	// 兼容旧入口下的链接，例如 /<entry>/login。
	if strings.HasPrefix(p, "/"+entry+"/") {
		s.setEntryCookie(c)
		s.ensureDeviceCookie(c)
		target := "/login"
		if rest := strings.TrimPrefix(p, "/"+entry); rest == "/login" || rest == "/install" || rest == "/unlock" || rest == "/recover" {
			target = rest
		}
		if c.Request.URL.RawQuery != "" {
			target += "?" + c.Request.URL.RawQuery
		}
		c.Redirect(http.StatusFound, target)
		return
	}

	// 登录与安装页：必须先在门禁入口拿到门禁 Cookie；已登录用户也允许打开，
	// 避免门禁过期后无法进入登录页重新登录。
	if p == "/login" || p == "/install" {
		if !s.hasEntryCookie(c) && s.sessionUser(c) == nil {
			s.entryNotFound(c)
			return
		}
		s.serveIndex(c)
		return
	}

	// 解锁与恢复页：新流程要求先登录再解锁。未登录时回到登录页；
	// 已有有效会话（例如开启会话保持后重启）可直接进入解锁页。
	if p == "/unlock" || p == "/recover" {
		if s.sessionUser(c) == nil {
			if s.hasEntryCookie(c) {
				c.Redirect(http.StatusFound, "/login")
				return
			}
			s.entryNotFound(c)
			return
		}
		s.serveIndex(c)
		return
	}

	// 控制台页面必须已登录。
	if s.sessionUser(c) != nil {
		s.serveIndex(c)
		return
	}

	// 未登录且未通过门禁入口：按原始路径直接返回 404，不做重定向，
	// 避免暴露登录页的存在，也避免 /login 在无门禁 Cookie 时二次 404。
	s.entryNotFound(c)
}

// entryNotFound 统一处理未通过入口门禁的请求，并计入失败限流。
// 没有门禁 Cookie 的请求只返回精简版 404；已通过入口但未登录的请求
// 才展示控制台样式的 404 页面（含请求路径与重新进入的提示）。
func (s *Server) entryNotFound(c *gin.Context) {
	if allowed, wait := s.allow(ratelimit.Entry, "entry:"+s.clientRateKey(c)); !allowed {
		rateLimited(c, wait)
		return
	}
	if !s.hasEntryCookie(c) {
		s.notFoundPlain(c)
		return
	}
	s.notFoundPage(c)
}

// readWebFile 读取嵌入的前端文件。生产构建只保留 gzip 表示（<name>.gz），
// 因此原始文件缺失时回退到 .gz 并解压；开发模式的本地目录直接读取原文件。
func (s *Server) readWebFile(name string) ([]byte, error) {
	if data, err := fs.ReadFile(s.WebFS, name); err == nil {
		return data, nil
	}
	compressed, err := s.WebFS.Open(name + ".gz")
	if err != nil {
		return nil, err
	}
	defer compressed.Close()
	reader, err := gzip.NewReader(compressed)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}

func (s *Server) serveIndex(c *gin.Context) {
	data, err := s.readWebFile("index.html")
	if err != nil {
		c.String(http.StatusInternalServerError, i18n.T(locale(c), "api.error.web_not_built", nil))
		return
	}
	// 每次返回页面都刷新门禁 Cookie 的有效期，避免使用过程中过期。
	s.setEntryCookie(c)
	// 首次访问页面时补发设备标识，后续保持稳定。
	s.ensureDeviceCookie(c)
	// 接口统一挂在门禁入口下，页面必须注入包含入口的接口前缀。
	// 页面本身已受门禁 Cookie 保护，这里不再额外隐藏入口。
	nonceValue, _ := c.Get(cspNonceKey)
	nonce, _ := nonceValue.(string)
	apiBase := "/" + s.Entry() + "/api"
	inject := fmt.Sprintf(
		`<script nonce=%q>window.__LACTSSL_LITE_API_BASE__=%q;</script>`,
		nonce, apiBase,
	)
	if bytes.Contains(data, []byte("</head>")) {
		data = bytes.Replace(data, []byte("</head>"), []byte(inject+"</head>"), 1)
	}
	// 页面包含运行时注入的门禁入口，且是否可访问与登录态相关，禁止缓存。
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "text/html; charset=utf-8", data)
}

func (s *Server) serveAsset(c *gin.Context, name string) {
	// 只允许规范化的 assets/ 路径和固定的公共图标，避免 /assets/../index.html
	// 这类路径被 path.Clean 归一化后绕过页面门禁。
	clean := path.Clean(name)
	if clean != name || !fs.ValidPath(clean) || clean == "." {
		c.Status(http.StatusNotFound)
		return
	}
	if !strings.HasPrefix(clean, "assets/") && clean != "favicon.svg" && clean != "favicon.ico" && clean != "logo.svg" {
		c.Status(http.StatusNotFound)
		return
	}
	// .br / .gz 是构建期的内部表示，不允许直接请求，避免绕过 Content-Encoding 协商。
	if strings.HasSuffix(clean, ".br") || strings.HasSuffix(clean, ".gz") {
		c.Status(http.StatusNotFound)
		return
	}

	contentType := mime.TypeByExtension(path.Ext(clean))
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	// 生产构建只保留预压缩的 <name>.gz（缺原始文件时由 .gz 解压出 identity
	// 表示）；开发模式没有 .gz 时直接读取原始文件。
	if compressed, err := s.WebFS.Open(clean + ".gz"); err == nil {
		defer compressed.Close()
		if acceptsEncoding(c.Request.Header.Get("Accept-Encoding"), "gzip") {
			s.setAssetHeaders(c, clean, contentType, "gzip")
			c.Header("Content-Encoding", "gzip")
			// ServeContent 在存在 Content-Encoding 时不会自动设置长度（担心
			// 外层再压缩），这里显式给出压缩表示的大小；Range 请求会由
			// ServeContent 覆盖为实际区间长度。
			if info, err := compressed.Stat(); err == nil {
				c.Header("Content-Length", strconv.FormatInt(info.Size(), 10))
			}
			serveAssetFile(c, clean, compressed)
			return
		}
		// 客户端不接受 gzip（例如明文 HTTP 下的部分浏览器）时流式解压，
		// 避免把整个资源读入内存。该路径不经过 ServeContent，需要自行处理 304。
		reader, err := gzip.NewReader(compressed)
		if err != nil {
			c.Status(http.StatusInternalServerError)
			return
		}
		defer reader.Close()
		s.setAssetHeaders(c, clean, contentType, "identity")
		if etagMatches(c.GetHeader("If-None-Match"), s.assetETag(clean, "identity")) {
			c.Writer.Header().Del("Content-Type")
			c.Status(http.StatusNotModified)
			return
		}
		c.Status(http.StatusOK)
		if c.Request.Method == http.MethodHead {
			return
		}
		_, _ = io.Copy(c.Writer, reader)
		return
	}

	raw, err := s.WebFS.Open(clean)
	if err != nil {
		// 资源不存在时不能沿用长期缓存头，否则 404 会被浏览器长期记住。
		c.Header("Cache-Control", "no-store")
		c.Status(http.StatusNotFound)
		return
	}
	defer raw.Close()
	s.setAssetHeaders(c, clean, contentType, "identity")
	serveAssetFile(c, clean, raw)
}

// hashedAssetName 匹配 Vite 产物中带内容哈希的文件名，例如 assets/index-DiwrgTda.js。
// 只有确认带指纹的资源才使用一年期 immutable，避免误伤固定名文件。
var hashedAssetName = regexp.MustCompile(`^assets/.+-[A-Za-z0-9_-]{8,}\.[A-Za-z0-9]+$`)

// assetCacheMaxAge 是前端静态资源在浏览器中的缓存时长（2 小时）。
// 与前端登录后一次性预取的记录有效期保持一致；过期后浏览器会带 ETag
// 重新校验，内容未变化时服务端只返回 304，不会重新下载。
const assetCacheMaxAge = 2 * 60 * 60

// assetCacheControl 返回静态资源的缓存策略。
func assetCacheControl(name string) string {
	if hashedAssetName.MatchString(name) {
		// 带内容指纹的资源在有效期内不会变化，可标记 immutable。
		return "public, max-age=" + strconv.Itoa(assetCacheMaxAge) + ", immutable"
	}
	// 未带指纹的资源（favicon、logo 等）同样缓存 2 小时，
	// 过期后由 ETag 判断是否需要更新。
	return "public, max-age=" + strconv.Itoa(assetCacheMaxAge)
}

// assetETag 为同一 URL 的不同编码表示生成弱 ETag。
// 哈希资源的文件名已经代表内容，无需再计算；未哈希资源（favicon、logo 等）
// 使用内容摘要，避免同名文件在升级或同版本重建后仍命中旧缓存。
// ServeContent 会用它处理 If-None-Match。
func (s *Server) assetETag(name, encoding string) string {
	if hashedAssetName.MatchString(name) {
		return `W/"` + name + ":" + encoding + `"`
	}
	cacheKey := name + ":" + encoding
	if cached, ok := s.assetETags.Load(cacheKey); ok {
		return cached.(string)
	}
	// 缺少原文件时（仅嵌入压缩表示的构建），identity 内容由 .gz 解压得到，
	// 与压缩表示共用同一份摘要来源。
	file := name
	if encoding == "gzip" {
		file = name + ".gz"
	} else if _, err := s.WebFS.Open(file); err != nil {
		file = name + ".gz"
	}
	tag := ""
	if f, err := s.WebFS.Open(file); err == nil {
		h := sha256.New()
		if _, err := io.Copy(h, f); err == nil {
			tag = `W/"` + hex.EncodeToString(h.Sum(nil)) + ":" + encoding + `"`
		}
		_ = f.Close()
	}
	if tag == "" {
		tag = `W/"` + name + ":" + encoding + `"`
	}
	s.assetETags.Store(cacheKey, tag)
	return tag
}

// setAssetHeaders 写入成功响应的缓存头。Vary 必须声明，因为同一 URL 会按
// Accept-Encoding 返回不同表示；ETag 也按表示区分，避免 gzip 与原文互串。
func (s *Server) setAssetHeaders(c *gin.Context, name, contentType, encoding string) {
	c.Header("Cache-Control", assetCacheControl(name))
	c.Header("ETag", s.assetETag(name, encoding))
	c.Header("Vary", "Accept-Encoding")
	c.Header("Content-Type", contentType)
}

// etagMatches 对 If-None-Match 做弱比较，仅用于不经过 ServeContent 的流式解压路径。
func etagMatches(ifNoneMatch, etag string) bool {
	if ifNoneMatch == "" {
		return false
	}
	want := strings.TrimPrefix(strings.TrimSpace(etag), "W/")
	for _, part := range strings.Split(ifNoneMatch, ",") {
		part = strings.TrimSpace(part)
		if part == "*" {
			return true
		}
		if strings.TrimPrefix(part, "W/") == want {
			return true
		}
	}
	return false
}

// serveAssetFile 用 ServeContent 流式返回资源，避免每次请求整文件进堆。
// name 是原始资源名，用于推断 MIME 与处理 Range，不包含 .gz 后缀。
func serveAssetFile(c *gin.Context, name string, file fs.File) {
	info, err := file.Stat()
	if err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	if seeker, ok := file.(io.ReadSeeker); ok {
		http.ServeContent(c.Writer, c.Request, name, info.ModTime(), seeker)
		return
	}
	c.Status(http.StatusOK)
	if c.Request.Method == http.MethodHead {
		return
	}
	_, _ = io.Copy(c.Writer, file)
}

// acceptsEncoding 解析 Accept-Encoding，判断是否接受指定编码。
// 显式声明优先于通配符；q=0 表示不接受，缺少 q 参数时按 q=1 处理。
func acceptsEncoding(header, encoding string) bool {
	encoding = strings.ToLower(encoding)
	wildcard := false
	for _, part := range strings.Split(header, ",") {
		fields := strings.Split(part, ";")
		name := strings.ToLower(strings.TrimSpace(fields[0]))
		if name == "" {
			continue
		}
		quality := 1.0
		for _, param := range fields[1:] {
			param = strings.TrimSpace(param)
			if strings.HasPrefix(param, "q=") {
				if value, err := strconv.ParseFloat(strings.TrimSpace(param[2:]), 64); err == nil {
					quality = value
				}
			}
		}
		switch name {
		case encoding:
			return quality > 0
		case "*":
			wildcard = quality > 0
		}
	}
	return wildcard
}

// rateLimiter 是基于令牌桶的内存限流器，按 key 维护少量状态。
type rateLimiter struct {
	mu          sync.Mutex
	buckets     map[string]*rateBucket
	maxKeys     int
	lastSweep   time.Time
	sweepPeriod time.Duration
}

type rateBucket struct {
	tokens float64
	last   time.Time
	window time.Duration
}

const (
	defaultLimiterMaxKeys = 10000
	defaultLimiterSweep   = time.Minute
)

func newRateLimiter(maxKeys int) *rateLimiter {
	if maxKeys <= 0 {
		maxKeys = defaultLimiterMaxKeys
	}
	return &rateLimiter{
		buckets:     make(map[string]*rateBucket),
		maxKeys:     maxKeys,
		lastSweep:   time.Now(),
		sweepPeriod: defaultLimiterSweep,
	}
}

// Allow 尝试从 key 对应的令牌桶中取一个令牌。
// max 为窗口内允许的次数，window 为窗口长度；返回 false 时 wait 为建议的重试等待时间。
func (l *rateLimiter) Allow(key string, max int, window time.Duration) (bool, time.Duration) {
	if max <= 0 || window <= 0 {
		return true, 0
	}
	now := time.Now()
	rate := float64(max) / window.Seconds()

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.buckets == nil {
		l.buckets = make(map[string]*rateBucket)
	}
	l.sweepLocked(now)

	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= l.maxKeys {
			l.evictLocked(now)
		}
		b = &rateBucket{tokens: float64(max), last: now, window: window}
		l.buckets[key] = b
	} else {
		b.tokens = math.Min(float64(max), b.tokens+now.Sub(b.last).Seconds()*rate)
		b.last = now
		b.window = window
	}

	if b.tokens < 1 {
		wait := time.Duration((1 - b.tokens) / rate * float64(time.Second))
		if wait < time.Second {
			wait = time.Second
		}
		return false, wait
	}
	b.tokens--
	return true, 0
}

// Reset 清除某个 key 的限流状态，通常用于登录成功后恢复配额。
func (l *rateLimiter) Reset(key string) {
	l.mu.Lock()
	delete(l.buckets, key)
	l.mu.Unlock()
}

// sweepLocked 定期删除长时间空闲的 key，避免 map 无限增长。
func (l *rateLimiter) sweepLocked(now time.Time) {
	if now.Sub(l.lastSweep) < l.sweepPeriod {
		return
	}
	l.lastSweep = now
	for key, b := range l.buckets {
		if now.Sub(b.last) > 2*b.window {
			delete(l.buckets, key)
		}
	}
}

// evictLocked 在达到容量上限时清理过期项；仍然超限时优先淘汰普通 bucket，
// 避免攻击者用大量唯一 key 把 login/reauth/setup 等安全关键限流状态挤掉。
func (l *rateLimiter) evictLocked(now time.Time) {
	var oldestNormal, oldestSensitive string
	var oldestNormalAt, oldestSensitiveAt time.Time
	for key, b := range l.buckets {
		if now.Sub(b.last) > 2*b.window {
			delete(l.buckets, key)
			continue
		}
		if isSensitiveRateKey(key) {
			if oldestSensitive == "" || b.last.Before(oldestSensitiveAt) {
				oldestSensitive, oldestSensitiveAt = key, b.last
			}
			continue
		}
		if oldestNormal == "" || b.last.Before(oldestNormalAt) {
			oldestNormal, oldestNormalAt = key, b.last
		}
	}
	if len(l.buckets) < l.maxKeys {
		return
	}
	if oldestNormal != "" {
		delete(l.buckets, oldestNormal)
		return
	}
	if oldestSensitive != "" {
		delete(l.buckets, oldestSensitive)
	}
}

// isSensitiveRateKey 标记不能作为普通 LRU 淘汰目标的限流桶。
// 这些桶对应登录/TOTP/再认证/初始化等安全入口。
func isSensitiveRateKey(key string) bool {
	for _, prefix := range []string{
		"login:", "reauth:", "setup:",
		"setup-restore:", "passkey:login:", "entry:",
		"crypto:unlock:", "crypto:recover:",
	} {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}
