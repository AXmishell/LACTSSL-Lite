// LACTSSL-Lite 是一款面向个人使用的 SSL 证书自动化管理工具。
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"lactssl/internal/api"
	"lactssl/internal/auth"
	"lactssl/internal/backup"
	"lactssl/internal/config"
	"lactssl/internal/i18n"
	"lactssl/internal/logging"
	"lactssl/internal/paneltls"
	plugin "lactssl/internal/plugin"
)

// cliLocale 从系统语言推断命令行语言。
func cliLocale() i18n.Locale {
	return i18n.ParseAcceptLanguage(os.Getenv("LANG"))
}

// cliText 翻译命令行文案。
func cliText(key string, pairs ...any) string { return i18n.Tf(cliLocale(), key, pairs...) }

func main() {
	// 上传插件沙箱包装器：由 pluginexec 以隐藏子命令方式启动，
	// 应用 Landlock/rlimit 后 exec 插件，不进入正常服务启动流程。
	if len(os.Args) > 1 && os.Args[1] == "__plugin_sandbox" {
		// 父进程负责降权；pluginexec 在宿主仍为 root 时会拒绝启动本包装器，
		// 因此这里不再依赖子进程环境变量做第二次降权（环境已被最小化过滤）。
		if err := plugin.RunSandboxCommand(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(126)
		}
		return
	}
	// Lua 插件运行器：同样以隐藏子命令方式启动，复用 __plugin_sandbox
	// 的 Landlock/rlimit 边界；脚本只通过 lactssl.* 能力与宿主交互。
	if len(os.Args) > 1 && os.Args[1] == "__lua_run" {
		os.Exit(plugin.RunLuaMain(os.Args[2:]))
	}
	// 管理命令不启动服务：`lactssl cli` 提供交互菜单，`start/stop/restart` 管理
	// 后台进程，`entry set <入口>` 等命令可直接修改数据库中的运行配置。
	if command, commandArgs, configPath, ok := commandInvocation(os.Args[1:]); ok {
		os.Exit(runCommand(command, commandArgs, configPath))
	}
	if len(os.Args) > 1 && os.Args[1] == "help" {
		fmt.Println(cliText("cli.usage"))
		return
	}

	if err := run(); err != nil {
		// 页面重启与备份恢复按正常退出处理，由 Docker 的 unless-stopped
		// 或 systemd 的 Restart=always 重新拉起。
		if errors.Is(err, errRestartRequested) {
			return
		}
		// run 的 defer 可能已经关闭日志文件，这里直接写 stderr，避免使用
		// log.Fatal 写入已关闭的句柄。
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run 执行完整的启动与关停流程，返回错误交由 main 统一退出。
func run() error {
	configPath := flag.String("config", config.DefaultPath, "config.yaml 文件路径")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), cliText("cli.usage"))
	}
	flag.Parse()

	// 上传插件 strict 沙箱通过同一二进制的隐藏子命令执行。
	exePath, exeErr := os.Executable()
	if exeErr == nil {
		plugin.SetSandboxLauncher(exePath)
	}

	cfg, err := config.LoadFrom(*configPath)
	if err != nil {
		return fmt.Errorf("%s: %w", cliText("cli.error.load_config"), err)
	}
	// 上次恢复请求写入的备份在打开数据库前应用，避免运行中替换 SQLite 文件。
	// applyPendingRestore 返回的 config 始终是本次进程应使用的有效配置：
	// 即使仅清理阶段失败（applied 为 true），也要采用已替换的配置。
	restored, applied, restoreErr := applyPendingRestore(cfg)
	if restoreErr != nil {
		log.Printf("%s: %v", cliText("cli.error.restore_backup"), restoreErr)
	}
	if applied {
		cfg = restored
		log.Println(cliText("cli.restore_applied"))
	}

	// 容器镜像不再通过入口脚本预建目录；TMPDIR 指向数据卷时需确保其存在，
	// 否则备份导出等使用 os.MkdirTemp("") 的流程会失败。
	if tmpDir := os.TempDir(); tmpDir != "" {
		if err := os.MkdirAll(tmpDir, 0o700); err != nil {
			log.Printf("创建临时目录失败: %v", err)
		}
	}

	// 日志应尽早在配置确定后初始化，使后续所有组件的标准输出与标准库 log
	// 都进入同一格式；恢复备份可能替换配置，因此放在恢复流程之后。
	closeLog, err := logging.Init(logging.Config{
		Level:      cfg.Log.Level,
		Format:     cfg.Log.Format,
		File:       cfg.Log.File,
		AlsoStdout: cfg.Log.AlsoStdout,
		MaxSizeMB:  cfg.Log.MaxSizeMB,
		MaxBackups: cfg.Log.MaxBackups,
		MaxAgeDays: cfg.Log.MaxAgeDays,
		Compress:   cfg.Log.Compress,
	})
	if err != nil {
		return fmt.Errorf("%s: %w", cliText("cli.error.init_log"), err)
	}
	defer func() {
		if err := closeLog(); err != nil {
			fmt.Fprintf(os.Stderr, "关闭日志文件失败: %v\n", err)
		}
	}()
	logger := logging.Component("main")
	if exeErr != nil {
		// 未注册沙箱启动器时插件仍可运行，但无法启用 strict 沙箱。
		logger.Warn("无法定位程序路径，插件沙箱不可用", "error", exeErr)
	}
	logger.Info("进程启动",
		"version", api.Version,
		"pid", os.Getpid(),
		"addr", cfg.Addr,
		"data_dir", config.DataDir,
		"log_level", cfg.Log.Level,
		"log_file", cfg.Log.File,
	)

	// 加密组件、数据库与密钥环必须按顺序初始化；任一失败都直接退出，
	// 避免在未加密或未解锁的状态下继续对外提供服务。
	conn, st, vault, err := initStore(cfg, logger)
	if err != nil {
		return err
	}
	defer conn.Close()

	// 运行配置已迁移到 settings：首次升级时把 config.yaml 中的旧值一次性导入，
	// 之后以数据库为准。必须早于 auth/API 初始化，限流、插件与会话策略才会生效。
	if err := config.EnsureRuntime(st, cfg); err != nil {
		return fmt.Errorf("加载运行配置失败: %w", err)
	}

	// 系统日志落库使用独立异步接收器，避免 SQLite 写入阻塞请求。
	// 运行配置就绪后才能确定全部日志的保留策略与最低级别。
	st.LogRetentionDays = cfg.Log.SystemRetentionDays
	st.LogMaxRows = cfg.Log.SystemMaxRows
	var systemSink *logging.DBSink
	if cfg.Log.SystemEnabled {
		systemSink = logging.NewDBSink(st, logging.DBSinkOptions{
			MinLevel:      logging.Level(cfg.Log.SystemLevel),
			IncludeAccess: cfg.Log.SystemAccess,
		})
	}
	if systemSink != nil {
		logging.SetSink(systemSink.Write)
		defer systemSink.Close()
	} else {
		// 丢弃数据库尚未就绪时暂存的启动日志。
		logging.SetSink(nil)
	}

	// 旧版本把后台调度器启停写入操作日志；升级后统一迁移到系统日志。
	// 失败不阻止启动，下次启动会再次尝试。
	if count, err := st.MigrateSchedulerOperationLogs(); err != nil {
		logger.Warn("迁移后台调度器日志失败", "error", err)
	} else if count > 0 {
		logger.Info("已迁移后台调度器日志到系统日志", "count", count)
	}

	// 旧版本把后台任务、部署、监控与通知执行写入操作日志；升级后迁移到
	// runtime + execution，并给历史进程日志补上 kind=process。
	// 失败不阻止启动，下次启动会再次尝试。
	if count, err := st.MigrateExecutionLogs(); err != nil {
		logger.Warn("迁移执行日志分类失败", "error", err)
	} else if count > 0 {
		logger.Info("已迁移执行日志分类", "count", count)
	}

	// 业务层初始化包含服务管理器、门禁入口与会话策略。
	manager, entry, err := prepareRuntime(cfg, st, vault, exePath, exeErr == nil, logger)
	if err != nil {
		return err
	}
	// 旧版本曾把插件仓库默认地址保存为镜像；升级后恢复为 GitHub raw。
	// 仅替换与旧默认值完全一致的配置，失败不阻止启动。
	if err := manager.MigratePluginRepoDefaults(); err != nil {
		logger.Warn("恢复插件仓库默认地址失败", "error", err)
	}

	// 会话保持开启时使用固定 jwt_secret 派生的子密钥，重启后旧令牌仍可通过校验；
	// 显式关闭时每次启动生成新的签名子密钥，旧令牌在重启后必然失效。
	var authManager *auth.Manager
	if cfg.SessionPersistence {
		authManager = auth.New(cfg.JWTSecret)
	} else {
		authManager, err = auth.NewBootScoped(cfg.JWTSecret)
		if err != nil {
			return fmt.Errorf("%s: %w", cliText("cli.error.init_auth"), err)
		}
	}

	server := newAPIServer(cfg, st, authManager, manager, entry, vault, logger)
	// 面板 TLS 配置独立于业务证书，使用 SQLCipher 数据库密钥派生的密钥加密保存。
	// 初始化失败时直接退出，避免启用 HTTPS 的实例静默降级为明文。
	panelTLS, err := paneltls.New(st, manager, server.Tasks, []byte(cfg.DatabaseCipherKey), logger)
	if err != nil {
		return fmt.Errorf("初始化面板 TLS 失败: %w", err)
	}
	server.PanelTLS = panelTLS
	// 用户计数只查询一次，同时用于初始化令牌判断与启动横幅。
	count, err := st.CountUsers()
	if err != nil {
		return fmt.Errorf("检查初始化状态失败: %w", err)
	}
	// 首次初始化需要控制台输出的一次性令牌，避免仅凭门禁入口就能匿名
	// 创建管理员或恢复数据库。初始化成功后令牌会被清空。
	setupToken, err := initialSetupToken(count)
	if err != nil {
		return err
	}
	if setupToken != "" {
		server.SetSetupToken(setupToken)
	}

	logPluginDiscovery(server, cfg)
	// 合并后的部署目标只有在插件脚本已提供规范 ID 时才迁移，避免旧版脚本
	// 安装环境下账号被改成不可用的新类型。
	// 数据库锁定时部署账号凭据不可读，跳过并在解锁后的下一次启动执行。
	if manager.SecretsReady() {
		// 迁移是幂等的，失败不应阻止服务启动，下次启动会再次尝试。
		// 部署参数拆分必须先于目标合并与本地目标直连迁移执行。
		if err := manager.MigrateDeployConfigSplit(); err != nil {
			logger.Error("部署参数拆分迁移失败，服务继续启动，将在下次启动重试", "error", err)
		}
		if err := manager.MigrateDeployTargets(); err != nil {
			logger.Error("部署目标迁移失败，服务继续启动，将在下次启动重试", "error", err)
		}
		if err := manager.MigrateLocalDeployTargets(); err != nil {
			logger.Error("本地文件部署目标迁移失败，服务继续启动，将在下次启动重试", "error", err)
		}
	} else {
		logger.Warn("数据库加密尚未解锁，已跳过部署目标迁移；解锁并重启后会再次执行")
	}
	server.Backup = backup.New(conn, cfg.DBPath, cfg.File, api.Version, cfg.DatabaseCipherKey)
	// 重启只提交有序退出请求，由 Docker、systemd 等外部进程管理器重新拉起。
	restartRequests := make(chan api.RestartReason, 1)
	server.RequestRestart = func(reason api.RestartReason) bool {
		select {
		case restartRequests <- reason:
			return true
		default:
			return false
		}
	}
	server.RestartManager = restartManager()
	if server.RestartManager == "" {
		logger.Warn("未检测到外部进程管理器，Web 重启不可用")
	} else {
		logger.Info("已识别外部进程管理器", "restart_manager", server.RestartManager)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// 已初始化且已解锁（含环境变量自动解锁）时，启动即补跑一次敏感字段迁移。
	// 未解锁时不读取任何敏感数据，等待 /crypto/unlock 触发。
	if vault.CanMigrate() {
		go func() {
			report, migrateErr := st.MigrateSecretsV2(context.Background())
			if migrateErr != nil {
				logger.Warn("启动时迁移数据库敏感字段失败", "error", migrateErr)
				return
			}
			logger.Info("启动时数据库敏感字段迁移完成",
				"scanned", report.Scanned,
				"rewritten", report.Rewritten,
				"skipped", report.Skipped,
				"failed", report.Failed,
			)
		}()
	}
	manager.Start(ctx)

	// config.yaml 的 server.tls 优先时，面板证书不会被使用，也不再消耗 ACME
	// 配额自动续期；移除 server.tls 并重启后自动恢复。
	if cfg.ServerTLS.Cert == "" {
		panelTLS.Start(ctx)
	}

	// 设置页切换 HTTPS 或修改证书来源时，不退出进程，而是在原进程内
	// 重建监听器；会话、数据库与后台任务保持不变。
	reloadHTTP := make(chan struct{}, 1)
	server.ReloadHTTP = func() {
		select {
		case reloadHTTP <- struct{}{}:
		default:
		}
	}

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(quit)

	var serveErr error
	firstRuntime := true
	stop := false
	restartRequested := false
	for !stop {
		// 监听必须在主流程同步完成：端口占用等错误应在打印入口前快速失败，
		// 而不是在后台协程里 log.Fatalf 跳过 defer 清理。
		listener, httpServer, mainTLSConfig, tlsEnabled, err := newHTTPRuntime(cfg, server.Router(), panelTLS)
		if err != nil {
			return err
		}
		if firstRuntime {
			// 监听已成功建立，此时再打印入口，避免端口未监听就提示可访问地址。
			printStartup(cfg, entry, count, setupToken, tlsEnabled)
			logger.Info("HTTP 服务监听",
				"addr", cfg.Addr,
				"tls", tlsEnabled,
			)
			firstRuntime = false
		} else {
			logger.Info("HTTP 服务监听已重新加载", "addr", cfg.Addr, "tls", tlsEnabled)
		}
		errCh := make(chan error, 1)
		go func(srv *http.Server, l net.Listener, tlsCfg *tls.Config) {
			errCh <- serve(srv, l, tlsCfg, cfg.ServerTLS.Cert, cfg.ServerTLS.Key)
		}(httpServer, listener, mainTLSConfig)

		select {
		case <-quit:
			log.Println(cliText("cli.shutting_down"))
			stop = true
		case reason := <-restartRequests:
			logRestartRequest(reason)
			restartRequested = true
			stop = true
		case <-reloadHTTP:
			logger.Info("重新加载 HTTP 监听", "addr", cfg.Addr)
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = httpServer.Shutdown(shutdownCtx)
			shutdownCancel()
			_ = listener.Close()
			// 等待 Serve 协程退出，避免下一轮绑定同一端口时旧监听器仍存活。
			select {
			case <-errCh:
			case <-time.After(5 * time.Second):
			}
			continue
		case err := <-errCh:
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("HTTP 服务异常退出", "error", err)
				serveErr = err
			}
			stop = true
		}

		// defer cancel 覆盖所有早退路径；Shutdown 前再显式取消一次，
		// 让后台任务先收到退出信号，再等待在途请求结束。
		cancel()
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = httpServer.Shutdown(shutdownCtx)
		shutdownCancel()
		_ = listener.Close()
	}
	log.Println(i18n.T(cliLocale(), "log.system.exit", nil))
	if serveErr != nil {
		return fmt.Errorf("%s: %w", cliText("cli.error.http_start"), serveErr)
	}
	if restartRequested {
		return errRestartRequested
	}
	return nil
}

// serve 在已创建好的监听器上启动 HTTP 服务。
// TLS 仍交给 ServeTLS 处理，以保留标准库的 HTTP/2 自动配置。
func serve(srv *http.Server, listener net.Listener, tlsConfig *tls.Config, certFile, keyFile string) error {
	if tlsConfig != nil {
		srv.TLSConfig = tlsConfig
		// 面板 TLS 使用 GetCertificate 动态取证书，certFile/keyFile 为空；
		// config.yaml 静态 TLS 仍把文件交给 ServeTLS 加载。
		return srv.ServeTLS(listener, certFile, keyFile)
	}
	return srv.Serve(listener)
}
