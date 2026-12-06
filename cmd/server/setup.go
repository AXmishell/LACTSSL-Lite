package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"lactssl/internal/api"
	"lactssl/internal/auth"
	"lactssl/internal/config"
	"lactssl/internal/db"
	"lactssl/internal/keyring"
	"lactssl/internal/logging"
	"lactssl/internal/netutil"
	"lactssl/internal/paneltls"
	plugin "lactssl/internal/plugin"
	"lactssl/internal/service"
	"lactssl/internal/store"
	"lactssl/internal/truststore"
	"lactssl/internal/util"
	"lactssl/internal/webui"
)

// prepareRuntime 初始化业务层：服务管理器、登录会话、门禁入口与官方插件。
// exeOK 为 false 时不把无法定位的程序目录加入受保护路径。
func prepareRuntime(cfg *config.Config, st *store.Store, vault *keyring.Vault, exePath string, exeOK bool, logger *slog.Logger) (*service.Manager, string, error) {
	manager := service.New(st)
	// 数据库加密已初始化但未解锁时，后台任务/安全提醒必须暂停，
	// 解锁后由各自的 tick 自动恢复，而不是永久退出。
	manager.SecretsReady = func() bool { return !vault.Initialized() || vault.Unlocked() }
	if vault.Initialized() && !vault.Unlocked() {
		logger.Warn("数据库敏感数据已加密且当前处于锁定状态，请先登录，再访问 /unlock 页面解锁后使用管理功能")
	}
	// 把系统根证书、导入的内部 CA 与私有 CA 合并成一个信任链文件。
	// Lua 插件进程、部署命令与通知渠道进程通过 SSL_CERT_FILE 读取它，
	// 从而在访问内网 HTTPS 目标时仍能完成证书校验。
	if bundlePath, err := manager.SyncTrustBundle(); err != nil {
		logger.Warn("生成 TLS 信任链失败", "error", err)
	} else if truststore.HasSystemBundle() && bundlePath != "" {
		if err := truststore.SetEnv(bundlePath); err != nil {
			logger.Warn("设置 TLS 信任链环境变量失败", "error", err)
		}
	}
	// 本地部署禁止写入数据目录、配置文件与程序目录，避免部署参数覆盖
	// 数据库、config.yaml 或正在运行的二进制。默认配置文件位于当前目录时
	// 只保护文件本身，不能把整个工作目录（如容器 /app）都判为受保护。
	protectedExe := ""
	if exeOK {
		protectedExe = exePath
	}
	manager.ProtectedPaths = protectedPaths(cfg, protectedExe)
	// Lite 版不执行历史数据迁移；这里只按保留策略清理系统日志。
	if err := st.CleanupSystemLogs(); err != nil {
		log.Printf("清理系统日志失败: %v", err)
	}
	// 默认开启会话保持：进程重启后保留服务端会话，并使用固定 jwt_secret 签发/校验 JWT。
	// 显式设置 security.session_persistence: false 时清空会话，并改用启动级随机子密钥，
	// 使所有旧令牌在重启后立即失效。
	if cfg.SessionPersistence {
		logger.Info("会话保持已启用：进程重启后保留登录会话")
	} else if err := st.DeleteAllSessions(); err != nil {
		log.Printf("清理历史登录会话失败: %v", err)
	}
	entry, err := ensureEntry(st, cfg.Entry)
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w", cliText("cli.error.init_entry"), err)
	}
	ensureDefaults(st)
	// 官方插件已改为 Lua 脚本：启动时把内嵌脚本同步到插件目录，再走统一
	// 的外部插件扫描流程。脚本内容变化时清理旧摘要缓存，避免被安装记录锚定。
	if cfg.NotifyPlugins.Enabled {
		migrateOfficialPlugins("notify", cfg.NotifyPlugins.Dir)
		syncOfficialPlugins(st, "notify", cfg.NotifyPlugins.Dir, plugin.InstallNotify)
	}
	if cfg.Plugins.Enabled {
		migrateOfficialPlugins("dns", cfg.Plugins.Dir)
		syncOfficialPlugins(st, "dns", cfg.Plugins.Dir, plugin.InstallDNS)
	}
	if cfg.DeployPlugins.Enabled {
		migrateOfficialPlugins("deploy", cfg.DeployPlugins.Dir)
		syncOfficialPlugins(st, "deploy", cfg.DeployPlugins.Dir, plugin.InstallDeploy)
	}
	// 恢复上次进程退出时尚未完成的安全提醒投递，避免队列一直等到下一条
	// 新事件写入后才被 worker 处理。
	manager.StartSecurityWorker()
	return manager, entry, nil
}

// newHTTPRuntime 同步创建监听器，并构造 HTTP 服务与主监听 TLS 配置。
// 端口占用等错误直接返回，避免在后台协程中失败后跳过 defer 清理。
//
// TLS 证书来源优先级：
//  1. config.yaml 中的 server.tls（静态文件，保持旧版行为）
//  2. 设置页保存的面板 TLS 证书（支持 GetCertificate 热加载）
//
// 返回的 bool 表示本次监听是否启用 TLS，用于启动横幅与运行状态。
func newHTTPRuntime(cfg *config.Config, handler http.Handler, trustedProxies netutil.TrustedSet, panelTLS *paneltls.Manager) (net.Listener, *http.Server, *tls.Config, bool, error) {
	listener, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return nil, nil, nil, false, fmt.Errorf("%s: %w", cliText("cli.error.http_start"), err)
	}
	if cfg.ProxyProtocol {
		listener = netutil.NewProxyProtoListener(listener, trustedProxies)
	}
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       10 * time.Minute,
		WriteTimeout:      10 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    1 << 20,
	}
	fileTLS := cfg.ServerTLS.Cert != ""
	panelTLSActive := !fileTLS && panelTLS != nil && panelTLS.Enabled() && panelTLS.HasCertificate()
	var tlsConfig *tls.Config
	if fileTLS || panelTLSActive {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		if panelTLSActive {
			tlsConfig.GetCertificate = panelTLS.GetCertificate
		}
		if cfg.ServerTLS.ProxyClientCA != "" {
			pool := x509.NewCertPool()
			data, readErr := os.ReadFile(cfg.ServerTLS.ProxyClientCA)
			if readErr != nil {
				_ = listener.Close()
				return nil, nil, nil, false, fmt.Errorf("读取 mTLS 代理客户端 CA 失败: %w", readErr)
			}
			if !pool.AppendCertsFromPEM(data) {
				_ = listener.Close()
				return nil, nil, nil, false, fmt.Errorf("mTLS 代理客户端 CA 中没有有效证书")
			}
			tlsConfig.ClientCAs = pool
			tlsConfig.ClientAuth = tls.VerifyClientCertIfGiven
		}
	}
	if panelTLS != nil {
		panelTLS.SetActive(panelTLSActive)
	}
	return listener, srv, tlsConfig, fileTLS || panelTLSActive, nil
}

// initStore 初始化加密组件、SQLCipher 数据库、密钥环与系统日志接收器。
// 返回的 systemSink 由调用方负责 Close；数据库句柄同样由调用方关闭。
func initStore(cfg *config.Config, logger *slog.Logger) (*db.Handle, *store.Store, *keyring.Vault, *logging.DBSink, error) {
	cipher, err := util.NewCipher(cfg.EncryptionKey)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("%s: %w", cliText("cli.error.init_crypto"), err)
	}
	dbKey, err := resolveDatabaseCipherKey(cfg)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("数据库加密密钥配置无效: %w", err)
	}
	cfg.DatabaseCipherKey = dbKey
	conn, err := openConfiguredDB(cfg)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("%s: %w", cliText("cli.error.init_db"), err)
	}
	logger.Info("SQLCipher 全库加密已启用")

	// v2 密钥环：未初始化时保持旧版 v1 兼容写入，初始化后写入 enc:v2。
	// 口令与恢复密钥不落配置，解锁状态只存在于当前进程内存中。
	vault, err := keyring.New(conn, cipher)
	if err != nil {
		_ = conn.Close()
		return nil, nil, nil, nil, fmt.Errorf("%s: %w", cliText("cli.error.init_crypto"), err)
	}
	// 自动化部署可通过环境变量自动解锁；日志只记录成功/失败，绝不输出口令。
	if passphrase := os.Getenv("LACTSSL_LITE_ENCRYPTION_PASSPHRASE"); passphrase != "" {
		if !vault.Initialized() {
			logger.Warn("已设置 LACTSSL_LITE_ENCRYPTION_PASSPHRASE，但数据库加密尚未初始化，忽略该变量")
		} else if err := vault.Unlock(context.Background(), passphrase); err != nil {
			logger.Warn("使用 LACTSSL_LITE_ENCRYPTION_PASSPHRASE 自动解锁数据库加密失败", "error", err)
		} else {
			logger.Info("数据库加密已通过环境变量自动解锁")
		}
	}

	st := store.New(conn, vault)
	// 系统日志落库使用独立异步接收器，避免 SQLite 写入阻塞请求。
	// 日志表在 db.Open 的迁移中已经创建，此时可以安全挂载接收器。
	st.SystemLogRetentionDays = cfg.Log.SystemRetentionDays
	st.SystemLogMaxRows = cfg.Log.SystemMaxRows
	var systemSink *logging.DBSink
	if cfg.Log.SystemEnabled {
		systemSink = logging.NewDBSink(st, logging.DBSinkOptions{
			MinLevel:      logging.Level(cfg.Log.SystemLevel),
			IncludeAccess: cfg.Log.SystemAccess,
		})
	}
	return conn, st, vault, systemSink, nil
}

// newAPIServer 构造 API 服务并写入插件、日志与安全相关配置。
func newAPIServer(cfg *config.Config, st *store.Store, authManager *auth.Manager, manager *service.Manager, entry string, vault *keyring.Vault, logger *slog.Logger) *api.Server {
	server := api.New(st, authManager, manager, entry, webui.Assets(), cfg.TrustedProxies, cfg.RateLimit)
	// 锁定门禁与 /crypto/* 接口依赖密钥环；未初始化时保持旧版兼容行为。
	server.Keys = vault
	if os.Getenv("LACTSSL_LITE_DEV_ORIGIN") == "1" {
		server.AllowLoopbackOrigin = true
		logger.Warn("LACTSSL_LITE_DEV_ORIGIN=1 已放宽 Origin 校验，仅限本地开发环境使用")
	}
	server.AccessLog = cfg.Log.AccessLog
	server.Logger = logging.Component("http")
	server.SystemLogEnabled = cfg.Log.SystemEnabled
	server.PublicURL = cfg.PublicURL
	server.ClientIPMode = cfg.ClientIPMode
	server.ConfigTLSCert = cfg.ServerTLS.Cert
	// 官方插件源码已合并进主仓库，默认注册内置实现；
	// 仍可通过类别开关与条目白名单按需启用。
	server.BuiltinPluginsEnabled = true
	server.PluginsEnabled = cfg.Plugins.Enabled
	server.PluginDir = cfg.Plugins.Dir
	server.PluginSandbox = cfg.Plugins.Sandbox
	server.PluginMemoryLimitMB = cfg.Plugins.MemoryLimitMB
	server.PluginTimeout = cfg.Plugins.Timeout
	server.PluginMaxOutputKB = cfg.Plugins.MaxOutputKB
	server.DeployPluginsEnabled = cfg.DeployPlugins.Enabled
	server.DeployPluginDir = cfg.DeployPlugins.Dir
	server.DeployPluginSandbox = cfg.DeployPlugins.Sandbox
	server.DeployPluginMemoryLimitMB = cfg.DeployPlugins.MemoryLimitMB
	server.DeployPluginTimeout = cfg.DeployPlugins.Timeout
	server.DeployPluginMaxOutputKB = cfg.DeployPlugins.MaxOutputKB
	server.NotifyPluginsEnabled = cfg.NotifyPlugins.Enabled
	server.NotifyPluginDir = cfg.NotifyPlugins.Dir
	server.NotifyPluginSandbox = cfg.NotifyPlugins.Sandbox
	server.NotifyPluginMemoryLimitMB = cfg.NotifyPlugins.MemoryLimitMB
	server.NotifyPluginTimeout = cfg.NotifyPlugins.Timeout
	server.NotifyPluginMaxOutputKB = cfg.NotifyPlugins.MaxOutputKB
	return server
}

// initialSetupToken 在尚无账户时生成一次性初始化令牌。
func initialSetupToken(count int64) (string, error) {
	if count != 0 {
		return "", nil
	}
	token, err := util.RandomHex(24)
	if err != nil {
		return "", fmt.Errorf("生成初始化令牌失败: %w", err)
	}
	return token, nil
}

// ensureEntry 读取或生成门禁入口。
func ensureEntry(st *store.Store, override string) (string, error) {
	if override != "" {
		entry, err := util.ValidateEntry(override)
		if err != nil {
			return "", err
		}
		previous, _ := st.GetSetting("security.entry")
		if err := st.SetSetting("security.entry", entry); err != nil {
			return "", err
		}
		if previous != "" && previous != entry {
			st.AddLogKey("system", 0, "warning", "log.system.entry_overridden", map[string]any{"previous": util.MaskSecret(previous), "entry": util.MaskSecret(entry)})
		}
		return entry, nil
	}
	if existing, _ := st.GetSetting("security.entry"); existing != "" {
		entry, err := util.ValidateEntry(existing)
		if err == nil {
			return entry, nil
		}
		// 旧入口无法作为路由段使用，重新生成以避免服务不可访问。
		st.AddLogKey("system", 0, "warning", "log.system.entry_invalid", map[string]any{"error": err.Error()})
	}
	entry, err := util.GenerateEntry()
	if err != nil {
		return "", err
	}
	if err := st.SetSetting("security.entry", entry); err != nil {
		return "", err
	}
	// 不在持久化日志中记录入口明文，避免日志/备份泄露门禁入口。
	st.AddLogKey("system", 0, "info", "log.system.entry_generated", map[string]any{"entry": util.MaskSecret(entry)})
	return entry, nil
}

// ensureDefaults 补齐默认设置，不覆盖已有值。
func ensureDefaults(st *store.Store) {
	defaults := map[string]string{
		"acme.ca":         "letsencrypt",
		"acme.key_type":   "ecdsa",
		"acme.renew_days": "30",
		"smtp.port":       "465",
		"smtp.ssl":        "true",
		"notify.enabled":  "false",
	}
	for key, value := range defaults {
		if existing, _ := st.GetSetting(key); existing == "" {
			_ = st.SetSetting(key, value)
		}
	}
}
