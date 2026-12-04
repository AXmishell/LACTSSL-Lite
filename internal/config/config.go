// Package config 负责加载 config.yaml 运行配置。
package config

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"lactssl/internal/ratelimit"
	"lactssl/internal/util"
)

// DefaultPath 是默认配置文件路径（相对当前工作目录）。
const DefaultPath = "config.yaml"

// DataDir 是固定的数据目录（相对当前工作目录），不提供配置项。
const DataDir = "data"

// defaultConfigTemplate 是编译进程序的配置模板；首次启动时直接复制为 config.yaml。
// 模板只随构建更新，运行期不再由代码拼装，避免模板与配置文件两处分别维护。
//
//go:embed config.yaml.example
var defaultConfigTemplate []byte

// Config 保存服务运行所需的全部基础配置。
type Config struct {
	Addr   string // 监听地址，例如 :8080
	DBPath string // SQLite 数据库文件（始终为 SQLCipher 全库加密）
	// DatabaseCipherKey 是运行期解析出的 SQLCipher 64 位十六进制原始密钥。
	// 优先取 LACTSSL_LITE_DB_KEY，否则读写 data/db.key；不写回配置文件。
	DatabaseCipherKey string
	JWTSecret         []byte // JWT 签名密钥
	EncryptionKey     []byte // 旧版 enc:v1 数据库字段加密盐；v2 使用 crypto_keys 中的随机 KDF 盐
	Entry             string // 初始门禁入口（来自配置文件）
	PublicURL         string // 对外访问地址（用于邮件链接等绝对地址）
	// SessionPersistence 为 true 时进程重启后保留登录会话（不清理 sessions 表，
	// 且 JWT 签名子密钥不随启动轮换），否则每次启动都会使所有旧登录失效。
	SessionPersistence bool             // 重启后保留登录会话
	TrustedProxies     []string         // 可信反向代理 CIDR；为空表示不信任任何代理头
	ClientIPMode       string           // auto（默认）或 cloudflare
	ProxyProtocol      bool             // 是否接受可信代理发送的 PROXY protocol v1/v2
	ServerTLS          ServerTLSConfig  // 主监听 TLS 与代理 mTLS 身份
	RateLimit          ratelimit.Config // 管理端限流阈值
	Plugins            PluginsConfig    // 外部 DNS 插件配置
	DeployPlugins      PluginsConfig    // 外部证书部署插件配置
	NotifyPlugins      PluginsConfig    // 外部通知插件配置
	Log                LogConfig        // 进程底层日志配置
	File               string           // 实际使用的配置文件路径
	// LegacySecretFile 是旧版本 data/jwt.secret 的候选路径。
	// 仅用于升级工具确认密钥已写入 config.yaml 后清理遗留文件，正常加载不再依赖它。
	LegacySecretFile string
}

// LogConfig 是进程级结构化日志配置，与数据库中的操作日志相互独立。
type LogConfig struct {
	Level      string // debug、info、warn、error
	Format     string // text、json
	File       string // 日志文件路径；为空表示只输出 stdout
	AlsoStdout bool   // 写文件时是否仍输出 stdout
	MaxSizeMB  int    // 单文件大小上限
	MaxBackups int    // 保留历史文件数量，0 表示不限制
	MaxAgeDays int    // 历史文件保留天数，0 表示不限制
	Compress   bool   // 是否压缩历史文件
	AccessLog  bool   // 是否记录 HTTP 访问日志
	// System 控制是否把进程日志写入数据库，供「系统日志」页面查看。
	SystemEnabled       bool
	SystemLevel         string
	SystemAccess        bool
	SystemRetentionDays int
	SystemMaxRows       int
}

// PluginsConfig 是 Lua 插件的运行配置（DNS、部署与通知插件各用一份）。
type PluginsConfig struct {
	Enabled bool
	Dir     string
	// Sandbox 仅作用于上传/外部的 Lua 插件进程；内置插件不需要沙箱。
	Sandbox       string
	MemoryLimitMB int
	Timeout       time.Duration
	MaxOutputKB   int
}

// ServerTLSConfig 是主监听的可选 TLS 配置。
// ProxyClientCA 非空时，持有该 CA 签发客户端证书的连接视为可信代理。
type ServerTLSConfig struct {
	Cert          string
	Key           string
	ProxyClientCA string
}

// fileConfig 对应 YAML 文件结构。
type fileConfig struct {
	Server struct {
		Addr           string   `yaml:"addr"`
		Host           string   `yaml:"host"`
		Port           int      `yaml:"port"`
		TrustedProxies []string `yaml:"trusted_proxies,omitempty"`
		ClientIPMode   string   `yaml:"client_ip_mode,omitempty"`
		ProxyProtocol  bool     `yaml:"proxy_protocol,omitempty"`
		TLS            struct {
			Cert          string `yaml:"cert"`
			Key           string `yaml:"key"`
			ProxyClientCA string `yaml:"proxy_client_ca"`
		} `yaml:"tls"`
	} `yaml:"server"`
	Database struct {
		Path string `yaml:"path"`
	} `yaml:"database"`
	Security struct {
		Entry              string `yaml:"entry"`
		PublicURL          string `yaml:"public_url"`
		SessionPersistence bool   `yaml:"session_persistence"`
		JWTSecret          string `yaml:"jwt_secret"`
		Salt               string `yaml:"salt"`
		RateLimit          struct {
			MaxKeys int                          `yaml:"max_keys"`
			Rules   map[string]fileRateLimitRule `yaml:"rules"`
		} `yaml:"rate_limit"`
	} `yaml:"security"`
	Plugins struct {
		Enabled        bool   `yaml:"enabled"`
		Dir            string `yaml:"dir"`
		Sandbox        string `yaml:"sandbox"`
		MemoryLimitMB  int    `yaml:"memory_limit_mb"`
		TimeoutSeconds int    `yaml:"timeout_seconds"`
		MaxOutputKB    int    `yaml:"max_output_kb"`
	} `yaml:"plugins"`
	DeployPlugins struct {
		Enabled        bool   `yaml:"enabled"`
		Dir            string `yaml:"dir"`
		Sandbox        string `yaml:"sandbox"`
		MemoryLimitMB  int    `yaml:"memory_limit_mb"`
		TimeoutSeconds int    `yaml:"timeout_seconds"`
		MaxOutputKB    int    `yaml:"max_output_kb"`
	} `yaml:"deploy_plugins"`
	NotifyPlugins struct {
		Enabled        bool   `yaml:"enabled"`
		Dir            string `yaml:"dir"`
		Sandbox        string `yaml:"sandbox"`
		MemoryLimitMB  int    `yaml:"memory_limit_mb"`
		TimeoutSeconds int    `yaml:"timeout_seconds"`
		MaxOutputKB    int    `yaml:"max_output_kb"`
	} `yaml:"notify_plugins"`
	Log struct {
		Level      string `yaml:"level"`
		Format     string `yaml:"format"`
		File       string `yaml:"file"`
		AlsoStdout bool   `yaml:"also_stdout"`
		MaxSizeMB  int    `yaml:"max_size_mb"`
		MaxBackups int    `yaml:"max_backups"`
		MaxAgeDays int    `yaml:"max_age_days"`
		Compress   bool   `yaml:"compress"`
		AccessLog  bool   `yaml:"access_log"`
		System     struct {
			Enabled       bool   `yaml:"enabled"`
			Level         string `yaml:"level"`
			Access        bool   `yaml:"access"`
			RetentionDays int    `yaml:"retention_days"`
			MaxRows       int    `yaml:"max_rows"`
		} `yaml:"system"`
	} `yaml:"log"`
}

// fileRateLimitRule 是 config.yaml 中单条限流规则的覆盖项。
// 使用指针区分「未配置」与「显式配置为 0」；未配置的字段回退到内置默认值。
type fileRateLimitRule struct {
	Max           *int `yaml:"max"`
	WindowSeconds *int `yaml:"window_seconds"`
}

// defaults 返回配置文件缺失字段时使用的默认值。
func defaults() *fileConfig {
	fc := &fileConfig{}
	fc.Server.Port = 8080
	fc.Server.ClientIPMode = "auto"
	fc.Security.RateLimit.MaxKeys = ratelimit.DefaultMaxKeys
	// 单管理员自托管场景默认保留登录会话，避免配置保存/升级重启后反复登录。
	// 安全敏感环境可在 config.yaml 中显式设置 session_persistence: false。
	fc.Security.SessionPersistence = true
	// 外部插件默认开启；目录为空时自动使用 data/plugins/dns。
	fc.Plugins.Enabled = true
	fc.Plugins.Sandbox = "strict"
	fc.Plugins.MemoryLimitMB = 128
	fc.Plugins.TimeoutSeconds = 60
	fc.Plugins.MaxOutputKB = 64
	// 部署插件会接收证书私钥，但默认开启；生产环境只应启用可信目标，
	// 目录为空时使用 data/plugins/deploy，与 DNS 插件目录分开。
	fc.DeployPlugins.Enabled = true
	fc.DeployPlugins.Sandbox = "strict"
	fc.DeployPlugins.MemoryLimitMB = 128
	fc.DeployPlugins.TimeoutSeconds = 300
	fc.DeployPlugins.MaxOutputKB = 64
	// 通知插件持有第三方推送密钥，但不接触证书私钥；默认启用，
	// 目录为空时使用 data/plugins/notify。
	fc.NotifyPlugins.Enabled = true
	fc.NotifyPlugins.Sandbox = "strict"
	fc.NotifyPlugins.MemoryLimitMB = 128
	fc.NotifyPlugins.TimeoutSeconds = 30
	fc.NotifyPlugins.MaxOutputKB = 64
	// 底层日志默认输出到 stdout，方便 Docker 采集；需要持久化时再配置 log.file。
	fc.Log.Level = "info"
	fc.Log.Format = "text"
	fc.Log.AlsoStdout = true
	fc.Log.MaxSizeMB = 20
	fc.Log.MaxBackups = 5
	fc.Log.MaxAgeDays = 30
	fc.Log.Compress = true
	fc.Log.AccessLog = true
	// 系统日志页面默认记录 info 及以上级别，但不把 HTTP 访问日志写库。
	fc.Log.System.Enabled = true
	fc.Log.System.Level = "info"
	fc.Log.System.Access = false
	fc.Log.System.RetentionDays = 7
	fc.Log.System.MaxRows = 20000
	return fc
}

// Load 读取当前工作目录下的 config.yaml，并确保目录与密钥存在。
func Load() (*Config, error) {
	return LoadFrom(DefaultPath)
}

// LoadFrom 读取指定路径的 config.yaml。
// 配置来自该文件与内置默认值。
func LoadFrom(path string) (*Config, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		path = DefaultPath
	}

	created, err := ensureConfigFile(path)
	if err != nil {
		return nil, err
	}
	fc, _, err := loadFile(path)
	if err != nil {
		return nil, err
	}
	// 已存在的配置文件可能权限过宽，启动时统一收紧到 0600。
	if !created {
		_ = os.Chmod(path, 0o600)
	}

	dataDir := DataDir
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("创建数据目录失败: %w", err)
	}
	// 数据目录包含数据库，仅允许当前用户访问。
	_ = os.Chmod(dataDir, 0o700)

	// 兼容旧版本：从 data/jwt.secret 迁移密钥，避免已有密文和登录令牌失效。
	legacy, _ := readSecretFile(filepath.Join(dataDir, "jwt.secret"))

	changed := created
	if strings.TrimSpace(fc.Security.JWTSecret) == "" {
		value, err := resolveSecret(legacy)
		if err != nil {
			return nil, err
		}
		fc.Security.JWTSecret = value
		changed = true
	}
	if strings.TrimSpace(fc.Security.Salt) == "" {
		value, err := resolveSecret(legacy)
		if err != nil {
			return nil, err
		}
		fc.Security.Salt = value
		changed = true
	}
	if changed {
		if err := writeYAML(path, fc); err != nil {
			return nil, err
		}
	}
	// 这两项直接决定令牌签名与敏感字段加密强度，过短的密钥会使整套认证与加密失去意义。
	const minSecretLength = 32
	if len(strings.TrimSpace(fc.Security.JWTSecret)) < minSecretLength {
		return nil, fmt.Errorf("security.jwt_secret 长度至少需要 %d 个字符，请使用随机高熵值", minSecretLength)
	}
	if len(strings.TrimSpace(fc.Security.Salt)) < minSecretLength {
		return nil, fmt.Errorf("security.salt 长度至少需要 %d 个字符，请使用随机高熵值", minSecretLength)
	}

	addr, err := resolveAddr(fc)
	if err != nil {
		return nil, err
	}

	dbPath := strings.TrimSpace(fc.Database.Path)
	if dbPath == "" {
		dbPath = filepath.Join(dataDir, "lactssl.db")
	}

	entry := strings.TrimSpace(fc.Security.Entry)

	publicURL := strings.TrimRight(strings.TrimSpace(fc.Security.PublicURL), "/")
	if err := validatePublicURL(publicURL); err != nil {
		return nil, err
	}

	// 会话保持默认开启：单管理员自托管场景重启后无需重新登录。
	// 显式关闭时，进程重启清空 sessions 表，JWT 使用启动级随机子密钥。
	sessionPersistence := fc.Security.SessionPersistence

	// 运行时使用规范化后的值，避免手工配置中的空白或 IPv4-mapped 写法
	// 让 Gin 解析失败，或把 ::ffff:x.x.x.x 误解析成过宽的 IPv6 网段。
	trustedProxies, err := NormalizeTrustedProxies(fc.Server.TrustedProxies)
	if err != nil {
		return nil, err
	}

	clientIPMode := strings.ToLower(strings.TrimSpace(fc.Server.ClientIPMode))
	if clientIPMode == "" {
		clientIPMode = "auto"
	}
	if clientIPMode != "auto" && clientIPMode != "cloudflare" {
		return nil, fmt.Errorf("server.client_ip_mode 必须是 auto 或 cloudflare")
	}
	serverTLS := ServerTLSConfig{
		Cert:          strings.TrimSpace(fc.Server.TLS.Cert),
		Key:           strings.TrimSpace(fc.Server.TLS.Key),
		ProxyClientCA: strings.TrimSpace(fc.Server.TLS.ProxyClientCA),
	}
	if (serverTLS.Cert == "") != (serverTLS.Key == "") {
		return nil, fmt.Errorf("server.tls.cert 与 server.tls.key 必须同时配置")
	}
	if serverTLS.ProxyClientCA != "" && serverTLS.Cert == "" {
		return nil, fmt.Errorf("server.tls.proxy_client_ca 需要同时配置 server.tls.cert / server.tls.key")
	}

	rateLimitCfg, err := resolveRateLimit(fc)
	if err != nil {
		return nil, err
	}

	pluginsCfg := PluginsConfig{
		Enabled:       fc.Plugins.Enabled,
		Dir:           strings.TrimSpace(fc.Plugins.Dir),
		Sandbox:       strings.ToLower(strings.TrimSpace(fc.Plugins.Sandbox)),
		MemoryLimitMB: fc.Plugins.MemoryLimitMB,
		Timeout:       time.Duration(fc.Plugins.TimeoutSeconds) * time.Second,
		MaxOutputKB:   fc.Plugins.MaxOutputKB,
	}
	if pluginsCfg.Sandbox == "" {
		pluginsCfg.Sandbox = "strict"
	}
	if pluginsCfg.Dir == "" {
		pluginsCfg.Dir = filepath.Join(dataDir, "plugins", "dns")
	}
	if err := validatePluginConfig("plugins", pluginsCfg); err != nil {
		return nil, err
	}

	deployPluginsCfg := PluginsConfig{
		Enabled:       fc.DeployPlugins.Enabled,
		Dir:           strings.TrimSpace(fc.DeployPlugins.Dir),
		Sandbox:       strings.ToLower(strings.TrimSpace(fc.DeployPlugins.Sandbox)),
		MemoryLimitMB: fc.DeployPlugins.MemoryLimitMB,
		Timeout:       time.Duration(fc.DeployPlugins.TimeoutSeconds) * time.Second,
		MaxOutputKB:   fc.DeployPlugins.MaxOutputKB,
	}
	if deployPluginsCfg.Sandbox == "" {
		deployPluginsCfg.Sandbox = "strict"
	}
	if deployPluginsCfg.Dir == "" {
		deployPluginsCfg.Dir = filepath.Join(dataDir, "plugins", "deploy")
	}
	if err := validatePluginConfig("deploy_plugins", deployPluginsCfg); err != nil {
		return nil, err
	}

	notifyPluginsCfg := PluginsConfig{
		Enabled:       fc.NotifyPlugins.Enabled,
		Dir:           strings.TrimSpace(fc.NotifyPlugins.Dir),
		Sandbox:       strings.ToLower(strings.TrimSpace(fc.NotifyPlugins.Sandbox)),
		MemoryLimitMB: fc.NotifyPlugins.MemoryLimitMB,
		Timeout:       time.Duration(fc.NotifyPlugins.TimeoutSeconds) * time.Second,
		MaxOutputKB:   fc.NotifyPlugins.MaxOutputKB,
	}
	if notifyPluginsCfg.Sandbox == "" {
		notifyPluginsCfg.Sandbox = "strict"
	}
	if notifyPluginsCfg.Dir == "" {
		notifyPluginsCfg.Dir = filepath.Join(dataDir, "plugins", "notify")
	}
	if err := validatePluginConfig("notify_plugins", notifyPluginsCfg); err != nil {
		return nil, err
	}

	logCfg := LogConfig{
		Level:      strings.ToLower(strings.TrimSpace(fc.Log.Level)),
		Format:     strings.ToLower(strings.TrimSpace(fc.Log.Format)),
		File:       strings.TrimSpace(fc.Log.File),
		AlsoStdout: fc.Log.AlsoStdout,
		MaxSizeMB:  fc.Log.MaxSizeMB,
		MaxBackups: fc.Log.MaxBackups,
		MaxAgeDays: fc.Log.MaxAgeDays,
		Compress:   fc.Log.Compress,
		AccessLog:  fc.Log.AccessLog,

		SystemEnabled:       fc.Log.System.Enabled,
		SystemLevel:         strings.ToLower(strings.TrimSpace(fc.Log.System.Level)),
		SystemAccess:        fc.Log.System.Access,
		SystemRetentionDays: fc.Log.System.RetentionDays,
		SystemMaxRows:       fc.Log.System.MaxRows,
	}
	if err := validateLogConfig(logCfg); err != nil {
		return nil, err
	}

	return &Config{
		Addr:               addr,
		DBPath:             dbPath,
		JWTSecret:          []byte(strings.TrimSpace(fc.Security.JWTSecret)),
		EncryptionKey:      []byte(strings.TrimSpace(fc.Security.Salt)),
		Entry:              entry,
		PublicURL:          publicURL,
		SessionPersistence: sessionPersistence,
		TrustedProxies:     trustedProxies,
		ClientIPMode:       clientIPMode,
		ProxyProtocol:      fc.Server.ProxyProtocol,
		ServerTLS:          serverTLS,
		RateLimit:          rateLimitCfg,
		Plugins:            pluginsCfg,
		DeployPlugins:      deployPluginsCfg,
		NotifyPlugins:      notifyPluginsCfg,
		Log:                logCfg,
		File:               path,
		LegacySecretFile:   filepath.Join(dataDir, "jwt.secret"),
	}, nil
}

// retiredRateLimitRules 记录 Lite 版已移除功能遗留的限流规则名。
// 这些键在旧配置中可能仍然存在，加载时直接忽略，保证升级后可以正常启动。
var retiredRateLimitRules = map[string]bool{
	"database_operation":       true,
	"log_archive_download":     true,
	"log_archive_delete":       true,
	"setup_config":             true,
	"setup_restart":            true,
	"settings_config_save":     true,
	"settings_config_backup":   true,
	"settings_config_download": true,
	"settings_config_restore":  true,
	"settings_config_delete":   true,
	"settings_config_restart":  true,
	"forgot_ip":                true,
	"forgot_account":           true,
	"csr_create":               true,
}

// resolveRateLimit 把配置文件中的局部覆盖合并到内置默认限流规则。
func resolveRateLimit(fc *fileConfig) (ratelimit.Config, error) {
	cfg := ratelimit.DefaultConfig()
	if fc.Security.RateLimit.MaxKeys != 0 {
		cfg.MaxKeys = fc.Security.RateLimit.MaxKeys
	}
	if cfg.MaxKeys < 1 || cfg.MaxKeys > 1000000 {
		return ratelimit.Config{}, fmt.Errorf("security.rate_limit.max_keys 必须在 1-1000000 之间")
	}
	for name, override := range fc.Security.RateLimit.Rules {
		// 已退役规则不参与合并，也不会写入生效配置。
		if retiredRateLimitRules[name] {
			continue
		}
		if !ratelimit.Known(name) {
			return ratelimit.Config{}, fmt.Errorf("security.rate_limit.rules.%s 不是已知的限流规则", name)
		}
		rule := cfg.For(name)
		if override.Max != nil {
			rule.Max = *override.Max
		}
		if override.WindowSeconds != nil {
			rule.Window = time.Duration(*override.WindowSeconds) * time.Second
		}
		if rule.Max < 0 || rule.Max > 1000000 {
			return ratelimit.Config{}, fmt.Errorf("security.rate_limit.rules.%s.max 必须在 0-1000000 之间", name)
		}
		if rule.Window < 0 || rule.Window > 7*24*time.Hour {
			return ratelimit.Config{}, fmt.Errorf("security.rate_limit.rules.%s.window_seconds 必须在 0-604800 之间", name)
		}
		if rule.Max > 0 && rule.Window <= 0 {
			return ratelimit.Config{}, fmt.Errorf("security.rate_limit.rules.%s.window_seconds 必须大于 0", name)
		}
		if rule.Max == 0 && ratelimit.SecurityCritical(name) {
			return ratelimit.Config{}, fmt.Errorf("security.rate_limit.rules.%s.max 不能为 0（该规则属于安全关键限流）", name)
		}
		cfg.Rules[name] = rule
	}
	return cfg, nil
}

// validatePluginConfig 校验外部插件配置范围，避免误配导致子进程无法启动。
func validatePluginConfig(section string, cfg PluginsConfig) error {
	if cfg.MemoryLimitMB < 0 || cfg.MemoryLimitMB > 4096 {
		return fmt.Errorf("%s.memory_limit_mb 必须在 0-4096 之间", section)
	}
	if cfg.Timeout < time.Second || cfg.Timeout > 10*time.Minute {
		return fmt.Errorf("%s.timeout_seconds 必须在 1-600 之间", section)
	}
	if cfg.MaxOutputKB < 1 || cfg.MaxOutputKB > 1024 {
		return fmt.Errorf("%s.max_output_kb 必须在 1-1024 之间", section)
	}
	return nil
}

// validateLogConfig 校验底层日志配置，避免非法值在启动后才暴露。
func validateLogConfig(cfg LogConfig) error {
	switch cfg.Level {
	case "debug", "info", "warn", "warning", "error":
	default:
		return fmt.Errorf("log.level 必须是 debug、info、warn 或 error")
	}
	switch cfg.Format {
	case "text", "json":
	default:
		return fmt.Errorf("log.format 必须是 text 或 json")
	}
	if cfg.MaxSizeMB < 1 || cfg.MaxSizeMB > 1024 {
		return fmt.Errorf("log.max_size_mb 必须在 1-1024 之间")
	}
	if cfg.MaxBackups < 0 || cfg.MaxBackups > 100 {
		return fmt.Errorf("log.max_backups 必须在 0-100 之间")
	}
	if cfg.MaxAgeDays < 0 || cfg.MaxAgeDays > 3650 {
		return fmt.Errorf("log.max_age_days 必须在 0-3650 之间")
	}
	switch cfg.SystemLevel {
	case "debug", "info", "warn", "warning", "error":
	default:
		return fmt.Errorf("log.system.level 必须是 debug、info、warn 或 error")
	}
	if cfg.SystemRetentionDays < 1 || cfg.SystemRetentionDays > 365 {
		return fmt.Errorf("log.system.retention_days 必须在 1-365 之间")
	}
	if cfg.SystemMaxRows < 100 || cfg.SystemMaxRows > 1000000 {
		return fmt.Errorf("log.system.max_rows 必须在 100-1000000 之间")
	}
	return nil
}

// loadFile 读取配置文件；文件不存在时返回默认配置。
func loadFile(path string) (*fileConfig, bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return defaults(), true, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("读取配置文件 %s 失败: %w", path, err)
	}
	fc := defaults()
	if err := yaml.Unmarshal(data, fc); err != nil {
		return nil, false, fmt.Errorf("解析配置文件 %s 失败: %w", path, err)
	}
	return fc, false, nil
}

// ValidateFile 校验一份配置文件是否能在启动阶段被安全加载。
// 该函数不做任何写入或密钥生成，供备份恢复等场景在落盘前做完整预检，
// 避免把会导致下次启动失败的配置写入 restore-pending。
func ValidateFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("读取配置文件 %s 失败: %w", path, err)
	}
	fc := defaults()
	if err := yaml.Unmarshal(data, fc); err != nil {
		return fmt.Errorf("解析配置文件 %s 失败: %w", path, err)
	}
	return validateFileValues(fc)
}

func validateFileValues(fc *fileConfig) error {
	const minSecretLength = 32
	// 为空表示启动时自动生成；非空则必须达到最小长度，否则 Load 会直接拒绝启动。
	if value := strings.TrimSpace(fc.Security.JWTSecret); value != "" && len(value) < minSecretLength {
		return fmt.Errorf("security.jwt_secret 长度至少需要 %d 个字符", minSecretLength)
	}
	if value := strings.TrimSpace(fc.Security.Salt); value != "" && len(value) < minSecretLength {
		return fmt.Errorf("security.salt 长度至少需要 %d 个字符", minSecretLength)
	}
	if value := strings.TrimSpace(fc.Security.Entry); value != "" {
		if _, err := util.ValidateEntry(value); err != nil {
			return err
		}
	}
	if err := validatePublicURL(strings.TrimRight(strings.TrimSpace(fc.Security.PublicURL), "/")); err != nil {
		return err
	}
	if _, err := resolveRateLimit(fc); err != nil {
		return err
	}
	if fc.Server.Port < 0 || fc.Server.Port > 65535 {
		return fmt.Errorf("配置项 server.port 不正确: %d", fc.Server.Port)
	}
	if err := validateListenAddr(strings.TrimSpace(fc.Server.Addr), "server.addr"); err != nil {
		return err
	}
	if _, err := NormalizeTrustedProxies(fc.Server.TrustedProxies); err != nil {
		return err
	}
	mode := strings.ToLower(strings.TrimSpace(fc.Server.ClientIPMode))
	if mode != "" && mode != "auto" && mode != "cloudflare" {
		return fmt.Errorf("server.client_ip_mode 必须是 auto 或 cloudflare")
	}
	if (strings.TrimSpace(fc.Server.TLS.Cert) == "") != (strings.TrimSpace(fc.Server.TLS.Key) == "") {
		return fmt.Errorf("server.tls.cert 与 server.tls.key 必须同时配置")
	}
	if strings.TrimSpace(fc.Server.TLS.ProxyClientCA) != "" && strings.TrimSpace(fc.Server.TLS.Cert) == "" {
		return fmt.Errorf("server.tls.proxy_client_ca 需要同时配置 server.tls.cert / server.tls.key")
	}
	if err := validatePluginConfig("plugins", PluginsConfig{
		Enabled:       fc.Plugins.Enabled,
		Dir:           strings.TrimSpace(fc.Plugins.Dir),
		MemoryLimitMB: fc.Plugins.MemoryLimitMB,
		Timeout:       time.Duration(fc.Plugins.TimeoutSeconds) * time.Second,
		MaxOutputKB:   fc.Plugins.MaxOutputKB,
	}); err != nil {
		return err
	}
	if err := validatePluginConfig("deploy_plugins", PluginsConfig{
		Enabled:       fc.DeployPlugins.Enabled,
		Dir:           strings.TrimSpace(fc.DeployPlugins.Dir),
		MemoryLimitMB: fc.DeployPlugins.MemoryLimitMB,
		Timeout:       time.Duration(fc.DeployPlugins.TimeoutSeconds) * time.Second,
		MaxOutputKB:   fc.DeployPlugins.MaxOutputKB,
	}); err != nil {
		return err
	}
	if err := validatePluginConfig("notify_plugins", PluginsConfig{
		Enabled:       fc.NotifyPlugins.Enabled,
		Dir:           strings.TrimSpace(fc.NotifyPlugins.Dir),
		MemoryLimitMB: fc.NotifyPlugins.MemoryLimitMB,
		Timeout:       time.Duration(fc.NotifyPlugins.TimeoutSeconds) * time.Second,
		MaxOutputKB:   fc.NotifyPlugins.MaxOutputKB,
	}); err != nil {
		return err
	}
	if err := validateLogConfig(LogConfig{
		Level:               strings.ToLower(strings.TrimSpace(fc.Log.Level)),
		Format:              strings.ToLower(strings.TrimSpace(fc.Log.Format)),
		MaxSizeMB:           fc.Log.MaxSizeMB,
		MaxBackups:          fc.Log.MaxBackups,
		MaxAgeDays:          fc.Log.MaxAgeDays,
		SystemLevel:         strings.ToLower(strings.TrimSpace(fc.Log.System.Level)),
		SystemRetentionDays: fc.Log.System.RetentionDays,
		SystemMaxRows:       fc.Log.System.MaxRows,
	}); err != nil {
		return err
	}
	return nil
}

// validatePublicURL 校验对外访问地址：必须是 http(s) 且不能包含路径、查询参数或片段。
func validatePublicURL(value string) error {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("security.public_url 必须是有效的 http 或 https 地址，且不能包含查询参数或片段")
	}
	if strings.TrimSpace(parsed.Path) != "" && strings.TrimRight(parsed.Path, "/") != "" {
		return fmt.Errorf("security.public_url 不能包含路径")
	}
	return nil
}

// validateHTTPURL 校验 ACME 等服务的 http(s) 基地址，允许带路径前缀。
func validateHTTPURL(value, field string) error {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return fmt.Errorf("%s 必须是有效的 http 或 https 地址", field)
	}
	return nil
}

// validateListenAddr 校验 host:port 形式的监听地址。
func validateListenAddr(value, field string) error {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil || port == "" {
		return fmt.Errorf("%s 格式不正确，应为 host:port: %s", field, value)
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return fmt.Errorf("%s 端口不正确: %s", field, value)
	}
	if host != "" && strings.ContainsAny(host, " /\\\t\r\n") {
		return fmt.Errorf("%s 主机名不正确: %s", field, value)
	}
	return nil
}

// resolveAddr 从配置文件计算监听地址。
func resolveAddr(fc *fileConfig) (string, error) {
	if addr := strings.TrimSpace(fc.Server.Addr); addr != "" {
		return addr, nil
	}
	port := fc.Server.Port
	if port == 0 {
		port = 8080
	}
	if port < 1 || port > 65535 {
		return "", fmt.Errorf("配置项 server.port 不正确: %d", port)
	}
	return net.JoinHostPort(strings.TrimSpace(fc.Server.Host), strconv.Itoa(port)), nil
}

// resolveSecret 优先复用旧版密钥文件，否则生成新的随机密钥。
func resolveSecret(legacy string) (string, error) {
	if legacy != "" {
		return legacy, nil
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("生成密钥失败: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// readSecretFile 读取旧版 data/jwt.secret。
func readSecretFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(data))
	if len(value) < 32 {
		return "", nil
	}
	return value, nil
}

// ensureConfigFile 在配置文件不存在时从内嵌模板创建，返回是否新建。
func ensureConfigFile(path string) (bool, error) {
	if _, err := os.Stat(path); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("检查配置文件 %s 失败: %w", path, err)
	}
	if err := writeFile(path, defaultConfigTemplate); err != nil {
		return false, err
	}
	return true, nil
}

// writeYAML 在补齐空密钥后回写配置文件。
// 优先就地修改 yaml.Node，保留用户注释与未知字段；解析失败时才退回结构体序列化。
func writeYAML(path string, fc *fileConfig) error {
	if data, err := os.ReadFile(path); err == nil {
		var doc yaml.Node
		if err := yaml.Unmarshal(data, &doc); err == nil {
			if root, err := documentMapping(&doc); err == nil {
				security, err := ensureMapping(root, "security")
				if err == nil {
					err = setScalar(security, "jwt_secret", "!!str", fc.Security.JWTSecret)
				}
				if err == nil {
					err = setScalar(security, "salt", "!!str", fc.Security.Salt)
				}
				if err == nil {
					var buf bytes.Buffer
					encoder := yaml.NewEncoder(&buf)
					encoder.SetIndent(2)
					encodeErr := encoder.Encode(&doc)
					if encodeErr == nil {
						encodeErr = encoder.Close()
					}
					if encodeErr == nil {
						if writeErr := writeFile(path, buf.Bytes()); writeErr == nil {
							return nil
						}
					}
				}
			}
		}
	}
	data, err := yaml.Marshal(fc)
	if err != nil {
		return fmt.Errorf("生成配置文件失败: %w", err)
	}
	return writeFile(path, data)
}

func writeFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		// 配置文件包含密钥，仅允许当前用户访问。
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("创建配置目录失败: %w", err)
		}
		_ = os.Chmod(dir, 0o700)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("写入配置文件 %s 失败: %w", path, err)
	}
	// 已存在的配置文件可能带着更宽松的权限，这里显式收紧。
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("设置配置文件权限失败: %w", err)
	}
	return nil
}
