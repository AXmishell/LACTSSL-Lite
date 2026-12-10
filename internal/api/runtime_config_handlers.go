package api

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"lactssl/internal/config"
	"lactssl/internal/i18n"
)

// runtimeConfigUpdate 是 PUT /settings/config 的请求体。
// 使用指针区分“未提交”与“提交零值”，允许按段更新。
type runtimeConfigUpdate struct {
	SessionPersistence *bool                     `json:"session_persistence"`
	RateLimit          *config.RateLimitSettings `json:"rate_limit"`
	Plugins            *config.PluginSettings    `json:"plugins"`
	DeployPlugins      *config.PluginSettings    `json:"deploy_plugins"`
	NotifyPlugins      *config.PluginSettings    `json:"notify_plugins"`
	LogSystem          *config.LogSystemSettings `json:"log_system"`
}

// getRuntimeConfig 返回从设置表读取的运行配置。
func (s *Server) getRuntimeConfig(c *gin.Context) {
	runtime, err := config.ReadRuntimeSettings(s.Store)
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	ok(c, gin.H{"config": runtime})
}

// updateRuntimeConfig 校验并保存运行配置。限流规则与日志保留策略可立即生效，
// 其余涉及监听、插件进程或日志 sink 的变更返回 restart_required。
func (s *Server) updateRuntimeConfig(c *gin.Context) {
	var body runtimeConfigUpdate
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	// 运行配置决定限流、插件沙箱与日志保留，属于安全敏感设置，要求再认证。
	if !s.requireReauthElevated(c) {
		return
	}

	current, err := config.ReadRuntimeSettings(s.Store)
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	next := current
	if body.SessionPersistence != nil {
		next.SessionPersistence = *body.SessionPersistence
	}
	if body.RateLimit != nil {
		next.RateLimit = *body.RateLimit
	}
	if body.Plugins != nil {
		next.Plugins = *body.Plugins
	}
	if body.DeployPlugins != nil {
		next.DeployPlugins = *body.DeployPlugins
	}
	if body.NotifyPlugins != nil {
		next.NotifyPlugins = *body.NotifyPlugins
	}
	if body.LogSystem != nil {
		next.LogSystem = *body.LogSystem
	}

	normalized, err := config.ApplyRuntimeSettings(s.Store, next)
	if err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	restartRequired := config.RequiresRestart(current, normalized)

	// 限流规则按请求读取，可在线替换；max_keys 变化已由 RequiresRestart 标记。
	if rate, err := config.RuntimeRateLimit(normalized.RateLimit); err == nil {
		s.SetRateLimits(rate)
	}
	// 系统日志保留策略由清理任务读取，可在线更新。
	s.Store.SystemLogRetentionDays = normalized.LogSystem.RetentionDays
	s.Store.SystemLogMaxRows = normalized.LogSystem.MaxRows

	s.Store.AddLogKey("settings", 0, "info", "log.settings.runtime_config_updated", map[string]any{
		"restart_required": restartRequired,
	})

	ok(c, gin.H{
		"message":          i18n.T(locale(c), "api.ok.settings_saved", nil),
		"config":           normalized,
		"restart_required": restartRequired,
	})
}
