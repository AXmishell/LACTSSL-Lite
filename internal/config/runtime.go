package config

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"time"

	"lactssl/internal/ratelimit"
)

// Settings 是运行配置所需的设置存储。*store.Store 实现了该接口。
type Settings interface {
	GetSetting(key string) (string, error)
	LookupSetting(key string) (string, bool, error)
	SetSetting(key, value string) error
	SetSettings(values map[string]string) error
}

// 运行配置在 settings 表中的键。新增键时应同时补充默认值、导入与校验逻辑。
const (
	RuntimeImportedKey = "config.runtime_imported_at"
	RuntimeLastGoodKey = "config.runtime_last_good"
	// keyLogRetentionMigrated 记录旧版系统日志保留策略是否已升级为全局默认值。
	keyLogRetentionMigrated = "config.log_retention_migrated_at"

	keySessionPersistence = "security.session_persistence"
	keyRateLimitMaxKeys   = "security.rate_limit.max_keys"
	keyRateLimitRules     = "security.rate_limit.rules"
	keyLogSystemEnabled   = "log.system.enabled"
	keyLogSystemLevel     = "log.system.level"
	keyLogSystemAccess    = "log.system.access"
	keyLogRetentionDays   = "log.system.retention_days"
	keyLogMaxRows         = "log.system.max_rows"
	keyEntry              = "security.entry"
	keyPublicURL          = "security.public_url"
)

// RateLimitRuleSetting 是单个限流规则在数据库中的表示。
type RateLimitRuleSetting struct {
	Max           int `json:"max"`
	WindowSeconds int `json:"window_seconds"`
}

// RateLimitSettings 是限流配置在数据库中的表示。
type RateLimitSettings struct {
	MaxKeys int                             `json:"max_keys"`
	Rules   map[string]RateLimitRuleSetting `json:"rules"`
}

// PluginSettings 是单个插件类别的运行配置。
type PluginSettings struct {
	Enabled        bool   `json:"enabled"`
	Dir            string `json:"dir"`
	Sandbox        string `json:"sandbox"`
	MemoryLimitMB  int    `json:"memory_limit_mb"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	MaxOutputKB    int    `json:"max_output_kb"`
}

// LogSystemSettings 是“系统日志入库”配置。
type LogSystemSettings struct {
	Enabled       bool   `json:"enabled"`
	Level         string `json:"level"`
	Access        bool   `json:"access"`
	RetentionDays int    `json:"retention_days"`
	MaxRows       int    `json:"max_rows"`
}

// RuntimeSettings 是从 config.yaml 迁移到 settings 表的运行配置集合。
type RuntimeSettings struct {
	SessionPersistence bool              `json:"session_persistence"`
	RateLimit          RateLimitSettings `json:"rate_limit"`
	Plugins            PluginSettings    `json:"plugins"`
	DeployPlugins      PluginSettings    `json:"deploy_plugins"`
	NotifyPlugins      PluginSettings    `json:"notify_plugins"`
	LogSystem          LogSystemSettings `json:"log_system"`
}

// DefaultRuntimeSettings 返回运行配置的内置默认值。
func DefaultRuntimeSettings() RuntimeSettings {
	rate := ratelimit.DefaultConfig()
	rules := make(map[string]RateLimitRuleSetting, len(rate.Rules))
	for name, rule := range rate.Rules {
		rules[name] = RateLimitRuleSetting{Max: rule.Max, WindowSeconds: int(rule.Window / time.Second)}
	}
	return RuntimeSettings{
		SessionPersistence: true,
		RateLimit: RateLimitSettings{
			MaxKeys: rate.MaxKeys,
			Rules:   rules,
		},
		Plugins: PluginSettings{
			Enabled:        true,
			Dir:            filepath.Join(DataDir, "plugins", "dns"),
			Sandbox:        "strict",
			MemoryLimitMB:  128,
			TimeoutSeconds: 60,
			MaxOutputKB:    64,
		},
		DeployPlugins: PluginSettings{
			Enabled:        true,
			Dir:            filepath.Join(DataDir, "plugins", "deploy"),
			Sandbox:        "strict",
			MemoryLimitMB:  128,
			TimeoutSeconds: 300,
			MaxOutputKB:    64,
		},
		NotifyPlugins: PluginSettings{
			Enabled:        true,
			Dir:            filepath.Join(DataDir, "plugins", "notify"),
			Sandbox:        "strict",
			MemoryLimitMB:  128,
			TimeoutSeconds: 30,
			MaxOutputKB:    64,
		},
		LogSystem: LogSystemSettings{
			Enabled:       true,
			Level:         "info",
			Access:        false,
			RetentionDays: 180,
			MaxRows:       1000000,
		},
	}
}

// CurrentRuntime 把内存中的有效配置转换为可写入 settings 的结构。
func CurrentRuntime(cfg *Config) RuntimeSettings {
	rules := make(map[string]RateLimitRuleSetting, len(cfg.RateLimit.Rules))
	for name, rule := range cfg.RateLimit.Rules {
		rules[name] = RateLimitRuleSetting{Max: rule.Max, WindowSeconds: int(rule.Window / time.Second)}
	}
	return RuntimeSettings{
		SessionPersistence: cfg.SessionPersistence,
		RateLimit: RateLimitSettings{
			MaxKeys: cfg.RateLimit.MaxKeys,
			Rules:   rules,
		},
		Plugins:       pluginSettings(cfg.Plugins),
		DeployPlugins: pluginSettings(cfg.DeployPlugins),
		NotifyPlugins: pluginSettings(cfg.NotifyPlugins),
		LogSystem: LogSystemSettings{
			Enabled:       cfg.Log.SystemEnabled,
			Level:         cfg.Log.SystemLevel,
			Access:        cfg.Log.SystemAccess,
			RetentionDays: cfg.Log.SystemRetentionDays,
			MaxRows:       cfg.Log.SystemMaxRows,
		},
	}
}

func pluginSettings(cfg PluginsConfig) PluginSettings {
	return PluginSettings{
		Enabled:        cfg.Enabled,
		Dir:            cfg.Dir,
		Sandbox:        cfg.Sandbox,
		MemoryLimitMB:  cfg.MemoryLimitMB,
		TimeoutSeconds: int(cfg.Timeout / time.Second),
		MaxOutputKB:    cfg.MaxOutputKB,
	}
}

// EnsureRuntime 在数据库打开后加载运行配置：
//  1. 首次升级时把 config.yaml 中的旧运行配置一次性导入 settings；
//  2. 之后一律以 settings 为准；
//  3. 加载成功后写入 last_good 快照，便于排查非法值。
func EnsureRuntime(st Settings, cfg *Config) error {
	marker, _, err := st.LookupSetting(RuntimeImportedKey)
	if err != nil {
		return err
	}
	if strings.TrimSpace(marker) == "" {
		if err := ImportRuntime(st, cfg); err != nil {
			return fmt.Errorf("导入运行配置失败: %w", err)
		}
		if err := st.SetSetting(RuntimeImportedKey, time.Now().UTC().Format(time.RFC3339)); err != nil {
			return err
		}
	}
	if err := migrateLogRetentionDefaults(st); err != nil {
		return err
	}

	runtime, err := ReadRuntimeSettings(st)
	if err != nil {
		return err
	}
	if err := ValidateRuntimeSettings(runtime); err != nil {
		slog.Warn("数据库中的运行配置无效，尝试回退到最近一次成功快照", "error", err)
		if good, ok := loadLastGood(st); ok {
			runtime = good
		} else {
			runtime = normalizeRuntime(DefaultRuntimeSettings())
		}
		// 自愈：把回退后的合法值写回，避免每次启动都重复告警。
		if _, applyErr := ApplyRuntimeSettings(st, runtime); applyErr != nil {
			slog.Warn("回写回退后的运行配置失败", "error", applyErr)
		}
	}
	applyRuntimeToConfig(cfg, runtime)

	// entry / public_url 仍由现有设置页维护，这里只负责把旧文件值导入后读回。
	if value, ok, err := st.LookupSetting(keyEntry); err != nil {
		return err
	} else if ok && strings.TrimSpace(value) != "" {
		cfg.Entry = strings.TrimSpace(value)
	}
	if value, ok, err := st.LookupSetting(keyPublicURL); err != nil {
		return err
	} else if ok {
		cfg.PublicURL = strings.TrimSpace(value)
	}
	saveLastGood(st, runtime)
	return nil
}

// migrateLogRetentionDefaults 把旧版默认的 7 天 / 2 万行升级为全局的
// 180 天 / 100 万行；用户自定义过的值保持不变。
func migrateLogRetentionDefaults(st Settings) error {
	marker, _, err := st.LookupSetting(keyLogRetentionMigrated)
	if err != nil || strings.TrimSpace(marker) != "" {
		return err
	}
	updates := make(map[string]string, 2)
	if value, ok, err := st.LookupSetting(keyLogRetentionDays); err != nil {
		return err
	} else if !ok || strings.TrimSpace(value) == "7" {
		updates[keyLogRetentionDays] = strconv.Itoa(DefaultRuntimeSettings().LogSystem.RetentionDays)
	}
	if value, ok, err := st.LookupSetting(keyLogMaxRows); err != nil {
		return err
	} else if !ok || strings.TrimSpace(value) == "20000" {
		updates[keyLogMaxRows] = strconv.Itoa(DefaultRuntimeSettings().LogSystem.MaxRows)
	}
	if len(updates) > 0 {
		if err := st.SetSettings(updates); err != nil {
			return err
		}
	}
	return st.SetSetting(keyLogRetentionMigrated, time.Now().UTC().Format(time.RFC3339))
}

// ImportRuntime 把当前 config.yaml 中的运行配置写入 settings。
func ImportRuntime(st Settings, cfg *Config) error {
	runtime := normalizeRuntime(CurrentRuntime(cfg))
	if err := ValidateRuntimeSettings(runtime); err != nil {
		return fmt.Errorf("config.yaml 中的运行配置无效: %w", err)
	}
	values, err := runtimeValues(runtime)
	if err != nil {
		return err
	}
	// entry / public_url 只在旧文件显式配置时覆盖，避免空值清掉数据库中已有设置。
	if entry := strings.TrimSpace(cfg.Entry); entry != "" {
		values[keyEntry] = entry
	}
	if publicURL := strings.TrimSpace(cfg.PublicURL); publicURL != "" {
		values[keyPublicURL] = publicURL
	}
	return st.SetSettings(values)
}

// ReadRuntimeSettings 从 settings 读取运行配置；缺失项使用内置默认值。
func ReadRuntimeSettings(st Settings) (RuntimeSettings, error) {
	runtime := DefaultRuntimeSettings()
	if value, ok, err := st.LookupSetting(keySessionPersistence); err != nil {
		return runtime, err
	} else if ok {
		if parsed, err := strconv.ParseBool(strings.TrimSpace(value)); err == nil {
			runtime.SessionPersistence = parsed
		} else {
			slog.Warn("运行配置值无效，已使用默认值", "key", keySessionPersistence, "error", err)
		}
	}
	if value, ok, err := st.LookupSetting(keyRateLimitMaxKeys); err != nil {
		return runtime, err
	} else if ok {
		if parsed, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
			runtime.RateLimit.MaxKeys = parsed
		} else {
			slog.Warn("运行配置值无效，已使用默认值", "key", keyRateLimitMaxKeys, "error", err)
		}
	}
	if value, ok, err := st.LookupSetting(keyRateLimitRules); err != nil {
		return runtime, err
	} else if ok && strings.TrimSpace(value) != "" {
		var rules map[string]RateLimitRuleSetting
		if err := json.Unmarshal([]byte(value), &rules); err != nil {
			slog.Warn("运行配置值无效，已使用默认值", "key", keyRateLimitRules, "error", err)
		} else {
			// 以默认规则为底，合并数据库覆盖值，保证新增内置规则自动出现。
			for name, rule := range rules {
				runtime.RateLimit.Rules[name] = rule
			}
		}
	}
	if err := readPluginSettings(st, "plugins", &runtime.Plugins); err != nil {
		return runtime, err
	}
	if err := readPluginSettings(st, "deploy_plugins", &runtime.DeployPlugins); err != nil {
		return runtime, err
	}
	if err := readPluginSettings(st, "notify_plugins", &runtime.NotifyPlugins); err != nil {
		return runtime, err
	}
	if err := readLogSystemSettings(st, &runtime.LogSystem); err != nil {
		return runtime, err
	}
	// 目录为空表示使用固定默认目录，读回时统一补全，避免 UI 显示空值。
	runtime = normalizeRuntime(runtime)
	return runtime, nil
}

func readPluginSettings(st Settings, section string, out *PluginSettings) error {
	if value, ok, err := st.LookupSetting(section + ".enabled"); err != nil {
		return err
	} else if ok {
		if parsed, err := strconv.ParseBool(strings.TrimSpace(value)); err == nil {
			out.Enabled = parsed
		} else {
			slog.Warn("运行配置值无效，已使用默认值", "key", section+".enabled", "error", err)
		}
	}
	if value, ok, err := st.LookupSetting(section + ".dir"); err != nil {
		return err
	} else if ok {
		out.Dir = strings.TrimSpace(value)
	}
	if value, ok, err := st.LookupSetting(section + ".sandbox"); err != nil {
		return err
	} else if ok {
		out.Sandbox = strings.ToLower(strings.TrimSpace(value))
	}
	if value, ok, err := st.LookupSetting(section + ".memory_limit_mb"); err != nil {
		return err
	} else if ok {
		if parsed, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
			out.MemoryLimitMB = parsed
		} else {
			slog.Warn("运行配置值无效，已使用默认值", "key", section+".memory_limit_mb", "error", err)
		}
	}
	if value, ok, err := st.LookupSetting(section + ".timeout_seconds"); err != nil {
		return err
	} else if ok {
		if parsed, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
			out.TimeoutSeconds = parsed
		} else {
			slog.Warn("运行配置值无效，已使用默认值", "key", section+".timeout_seconds", "error", err)
		}
	}
	if value, ok, err := st.LookupSetting(section + ".max_output_kb"); err != nil {
		return err
	} else if ok {
		if parsed, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
			out.MaxOutputKB = parsed
		} else {
			slog.Warn("运行配置值无效，已使用默认值", "key", section+".max_output_kb", "error", err)
		}
	}
	return nil
}

func readLogSystemSettings(st Settings, out *LogSystemSettings) error {
	if value, ok, err := st.LookupSetting(keyLogSystemEnabled); err != nil {
		return err
	} else if ok {
		if parsed, err := strconv.ParseBool(strings.TrimSpace(value)); err == nil {
			out.Enabled = parsed
		} else {
			slog.Warn("运行配置值无效，已使用默认值", "key", keyLogSystemEnabled, "error", err)
		}
	}
	if value, ok, err := st.LookupSetting(keyLogSystemLevel); err != nil {
		return err
	} else if ok {
		out.Level = strings.ToLower(strings.TrimSpace(value))
	}
	if value, ok, err := st.LookupSetting(keyLogSystemAccess); err != nil {
		return err
	} else if ok {
		if parsed, err := strconv.ParseBool(strings.TrimSpace(value)); err == nil {
			out.Access = parsed
		} else {
			slog.Warn("运行配置值无效，已使用默认值", "key", keyLogSystemAccess, "error", err)
		}
	}
	if value, ok, err := st.LookupSetting(keyLogRetentionDays); err != nil {
		return err
	} else if ok {
		if parsed, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
			out.RetentionDays = parsed
		} else {
			slog.Warn("运行配置值无效，已使用默认值", "key", keyLogRetentionDays, "error", err)
		}
	}
	if value, ok, err := st.LookupSetting(keyLogMaxRows); err != nil {
		return err
	} else if ok {
		if parsed, err := strconv.Atoi(strings.TrimSpace(value)); err == nil {
			out.MaxRows = parsed
		} else {
			slog.Warn("运行配置值无效，已使用默认值", "key", keyLogMaxRows, "error", err)
		}
	}
	return nil
}

// ApplyRuntimeSettings 校验并原子写入运行配置，返回规范化后的结果。
func ApplyRuntimeSettings(st Settings, runtime RuntimeSettings) (RuntimeSettings, error) {
	runtime = normalizeRuntime(runtime)
	if err := ValidateRuntimeSettings(runtime); err != nil {
		return runtime, err
	}
	values, err := runtimeValues(runtime)
	if err != nil {
		return runtime, err
	}
	if err := st.SetSettings(values); err != nil {
		return runtime, err
	}
	saveLastGood(st, runtime)
	return runtime, nil
}

// ValidateRuntimeSettings 校验运行配置范围，供 API 保存与启动加载共用。
func ValidateRuntimeSettings(runtime RuntimeSettings) error {
	if err := validateRateLimitSettings(runtime.RateLimit); err != nil {
		return err
	}
	if err := validatePluginSettings("plugins", runtime.Plugins); err != nil {
		return err
	}
	if err := validatePluginSettings("deploy_plugins", runtime.DeployPlugins); err != nil {
		return err
	}
	if err := validatePluginSettings("notify_plugins", runtime.NotifyPlugins); err != nil {
		return err
	}
	return validateLogSystemSettings(runtime.LogSystem)
}

func validateRateLimitSettings(settings RateLimitSettings) error {
	if settings.MaxKeys < 1 || settings.MaxKeys > 1000000 {
		return fmt.Errorf("security.rate_limit.max_keys 必须在 1-1000000 之间")
	}
	for name, override := range settings.Rules {
		if retiredRateLimitRules[name] {
			continue
		}
		if !ratelimit.Known(name) {
			return fmt.Errorf("security.rate_limit.rules.%s 不是已知的限流规则", name)
		}
		if override.Max < 0 || override.Max > 1000000 {
			return fmt.Errorf("security.rate_limit.rules.%s.max 必须在 0-1000000 之间", name)
		}
		if override.WindowSeconds < 0 || override.WindowSeconds > 604800 {
			return fmt.Errorf("security.rate_limit.rules.%s.window_seconds 必须在 0-604800 之间", name)
		}
		if override.Max > 0 && override.WindowSeconds <= 0 {
			return fmt.Errorf("security.rate_limit.rules.%s.window_seconds 必须大于 0", name)
		}
		if override.Max == 0 && ratelimit.SecurityCritical(name) {
			return fmt.Errorf("security.rate_limit.rules.%s.max 不能为 0（该规则属于安全关键限流）", name)
		}
	}
	return nil
}

func validatePluginSettings(section string, settings PluginSettings) error {
	return validatePluginConfig(section, PluginsConfig{
		Enabled:       settings.Enabled,
		Dir:           settings.Dir,
		Sandbox:       settings.Sandbox,
		MemoryLimitMB: settings.MemoryLimitMB,
		Timeout:       time.Duration(settings.TimeoutSeconds) * time.Second,
		MaxOutputKB:   settings.MaxOutputKB,
	})
}

func validateLogSystemSettings(settings LogSystemSettings) error {
	switch settings.Level {
	case "debug", "info", "warn", "warning", "error":
	default:
		return fmt.Errorf("log.system.level 必须是 debug、info、warn 或 error")
	}
	if settings.RetentionDays < 1 || settings.RetentionDays > 365 {
		return fmt.Errorf("log.system.retention_days 必须在 1-365 之间")
	}
	if settings.MaxRows < 100 || settings.MaxRows > 1000000 {
		return fmt.Errorf("log.system.max_rows 必须在 100-1000000 之间")
	}
	return nil
}

// RuntimeRateLimit 把数据库中的限流配置转换为运行期结构。
func RuntimeRateLimit(settings RateLimitSettings) (ratelimit.Config, error) {
	if err := validateRateLimitSettings(settings); err != nil {
		return ratelimit.Config{}, err
	}
	cfg := ratelimit.DefaultConfig()
	cfg.MaxKeys = settings.MaxKeys
	for name, override := range settings.Rules {
		if retiredRateLimitRules[name] {
			continue
		}
		cfg.Rules[name] = ratelimit.Rule{
			Max:    override.Max,
			Window: time.Duration(override.WindowSeconds) * time.Second,
		}
	}
	return cfg, nil
}

// RequiresRestart 判断两次运行配置之间是否存在只能在进程重启后生效的变更。
func RequiresRestart(prev, next RuntimeSettings) bool {
	if prev.SessionPersistence != next.SessionPersistence {
		return true
	}
	if prev.RateLimit.MaxKeys != next.RateLimit.MaxKeys {
		return true
	}
	if !reflect.DeepEqual(prev.Plugins, next.Plugins) ||
		!reflect.DeepEqual(prev.DeployPlugins, next.DeployPlugins) ||
		!reflect.DeepEqual(prev.NotifyPlugins, next.NotifyPlugins) {
		return true
	}
	return prev.LogSystem.Enabled != next.LogSystem.Enabled ||
		prev.LogSystem.Level != next.LogSystem.Level ||
		prev.LogSystem.Access != next.LogSystem.Access
}

func applyRuntimeToConfig(cfg *Config, runtime RuntimeSettings) {
	cfg.SessionPersistence = runtime.SessionPersistence
	if rate, err := RuntimeRateLimit(runtime.RateLimit); err == nil {
		cfg.RateLimit = rate
	} else {
		slog.Warn("数据库中的限流配置无效，已使用内置默认值", "error", err)
	}
	cfg.Plugins = pluginsConfig(runtime.Plugins, filepath.Join(DataDir, "plugins", "dns"))
	cfg.DeployPlugins = pluginsConfig(runtime.DeployPlugins, filepath.Join(DataDir, "plugins", "deploy"))
	cfg.NotifyPlugins = pluginsConfig(runtime.NotifyPlugins, filepath.Join(DataDir, "plugins", "notify"))
	cfg.Log.SystemEnabled = runtime.LogSystem.Enabled
	cfg.Log.SystemLevel = runtime.LogSystem.Level
	cfg.Log.SystemAccess = runtime.LogSystem.Access
	cfg.Log.SystemRetentionDays = runtime.LogSystem.RetentionDays
	cfg.Log.SystemMaxRows = runtime.LogSystem.MaxRows
}

func pluginsConfig(settings PluginSettings, defaultDir string) PluginsConfig {
	dir := strings.TrimSpace(settings.Dir)
	if dir == "" {
		dir = defaultDir
	}
	sandbox := strings.ToLower(strings.TrimSpace(settings.Sandbox))
	if sandbox == "" {
		sandbox = "strict"
	}
	return PluginsConfig{
		Enabled:       settings.Enabled,
		Dir:           dir,
		Sandbox:       sandbox,
		MemoryLimitMB: settings.MemoryLimitMB,
		Timeout:       time.Duration(settings.TimeoutSeconds) * time.Second,
		MaxOutputKB:   settings.MaxOutputKB,
	}
}

func normalizeRuntime(runtime RuntimeSettings) RuntimeSettings {
	runtime.Plugins = normalizePluginSettings(runtime.Plugins, filepath.Join(DataDir, "plugins", "dns"))
	runtime.DeployPlugins = normalizePluginSettings(runtime.DeployPlugins, filepath.Join(DataDir, "plugins", "deploy"))
	runtime.NotifyPlugins = normalizePluginSettings(runtime.NotifyPlugins, filepath.Join(DataDir, "plugins", "notify"))
	runtime.LogSystem.Level = strings.ToLower(strings.TrimSpace(runtime.LogSystem.Level))
	if runtime.LogSystem.Level == "" {
		runtime.LogSystem.Level = "info"
	}
	if runtime.RateLimit.Rules == nil {
		runtime.RateLimit.Rules = map[string]RateLimitRuleSetting{}
	}
	return runtime
}

func normalizePluginSettings(settings PluginSettings, defaultDir string) PluginSettings {
	settings.Dir = strings.TrimSpace(settings.Dir)
	if settings.Dir == "" {
		settings.Dir = defaultDir
	}
	settings.Sandbox = strings.ToLower(strings.TrimSpace(settings.Sandbox))
	if settings.Sandbox == "" {
		settings.Sandbox = "strict"
	}
	return settings
}

func runtimeValues(runtime RuntimeSettings) (map[string]string, error) {
	rules, err := json.Marshal(runtime.RateLimit.Rules)
	if err != nil {
		return nil, err
	}
	values := map[string]string{
		keySessionPersistence: strconv.FormatBool(runtime.SessionPersistence),
		keyRateLimitMaxKeys:   strconv.Itoa(runtime.RateLimit.MaxKeys),
		keyRateLimitRules:     string(rules),
		keyLogSystemEnabled:   strconv.FormatBool(runtime.LogSystem.Enabled),
		keyLogSystemLevel:     runtime.LogSystem.Level,
		keyLogSystemAccess:    strconv.FormatBool(runtime.LogSystem.Access),
		keyLogRetentionDays:   strconv.Itoa(runtime.LogSystem.RetentionDays),
		keyLogMaxRows:         strconv.Itoa(runtime.LogSystem.MaxRows),
	}
	addPluginValues(values, "plugins", runtime.Plugins)
	addPluginValues(values, "deploy_plugins", runtime.DeployPlugins)
	addPluginValues(values, "notify_plugins", runtime.NotifyPlugins)
	return values, nil
}

func addPluginValues(values map[string]string, section string, settings PluginSettings) {
	values[section+".enabled"] = strconv.FormatBool(settings.Enabled)
	values[section+".dir"] = settings.Dir
	values[section+".sandbox"] = settings.Sandbox
	values[section+".memory_limit_mb"] = strconv.Itoa(settings.MemoryLimitMB)
	values[section+".timeout_seconds"] = strconv.Itoa(settings.TimeoutSeconds)
	values[section+".max_output_kb"] = strconv.Itoa(settings.MaxOutputKB)
}

func saveLastGood(st Settings, runtime RuntimeSettings) {
	data, err := json.Marshal(runtime)
	if err != nil {
		return
	}
	_ = st.SetSetting(RuntimeLastGoodKey, string(data))
}

// loadLastGood 读取并校验最近一次成功加载的运行配置快照。
func loadLastGood(st Settings) (RuntimeSettings, bool) {
	raw, ok, err := st.LookupSetting(RuntimeLastGoodKey)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return RuntimeSettings{}, false
	}
	var runtime RuntimeSettings
	if err := json.Unmarshal([]byte(raw), &runtime); err != nil {
		return RuntimeSettings{}, false
	}
	if err := ValidateRuntimeSettings(runtime); err != nil {
		return RuntimeSettings{}, false
	}
	return normalizeRuntime(runtime), true
}
