package api

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"lactssl/internal/ratelimit"
)

// RestartReason 标识有序退出请求的来源。
type RestartReason string

const (
	RestartManual  RestartReason = "manual"
	RestartRestore RestartReason = "restore"
)

// restartProcess 请求当前进程有序退出，由外部进程管理器重新拉起。
func (s *Server) restartProcess(c *gin.Context) {
	if !s.requireReauthElevated(c) {
		return
	}
	if s.RequestRestart == nil {
		failKey(c, http.StatusServiceUnavailable, "api.error.restart_unavailable")
		return
	}
	if s.RestartManager == "" {
		failKey(c, http.StatusConflict, "api.error.restart_manager_missing")
		return
	}
	if s.pendingRestore() {
		failKey(c, http.StatusConflict, "api.error.restart_pending_restore")
		return
	}
	if allowed, wait := s.allow(ratelimit.SystemRestart, "system-restart:"+s.clientRateKey(c)); !allowed {
		rateLimited(c, wait)
		return
	}
	if !s.RequestRestart(RestartManual) {
		failKey(c, http.StatusConflict, "api.error.restart_busy")
		return
	}
	s.addLog(c, "settings", 0, "warning", "log.system.restart_requested", map[string]any{
		"manager": s.RestartManager,
	})
	c.JSON(http.StatusAccepted, gin.H{
		"success": true,
		"data": gin.H{
			"restarting": true,
			"manager":    s.RestartManager,
		},
	})
}

// pendingRestore 判断是否存在等待进程重启应用的备份。
func (s *Server) pendingRestore() bool {
	if s.Backup == nil {
		return false
	}
	info, err := s.Backup.Info()
	return err == nil && info.PendingRestore
}
