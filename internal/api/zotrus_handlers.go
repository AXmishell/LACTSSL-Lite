package api

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"lactssl/internal/i18n"
	"lactssl/internal/service"
)

// getZotrusOrder 返回任务当前等待自动 DNS 验证的零信订单。
func (s *Server) getZotrusOrder(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	task, err := s.Store.GetTask(id)
	if err != nil {
		failKey(c, http.StatusNotFound, "api.error.task_not_found")
		return
	}
	order, err := s.Manager.GetZotrusOrder(task.ID)
	if err != nil {
		failErr(c, http.StatusNotFound, err)
		return
	}
	ok(c, order)
}

// continueZotrusTask 立即触发一次内部自动重试：重新写入 DNS 记录并继续验证。
// 正常流程由后台调度自动执行，此接口仅用于手动催促。
func (s *Server) continueZotrusTask(c *gin.Context) {
	s.runZotrusTask(c, true)
}

// resetZotrusTask 丢弃当前验证记录并重新创建零信订单。
func (s *Server) resetZotrusTask(c *gin.Context) {
	s.runZotrusTask(c, false)
}

func (s *Server) runZotrusTask(c *gin.Context, resume bool) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	task, err := s.Store.GetTask(id)
	if err != nil {
		failKey(c, http.StatusNotFound, "api.error.task_not_found")
		return
	}
	if task.Status == "running" {
		failKey(c, http.StatusBadRequest, "api.error.task_running")
		return
	}
	if task.CAPoolID != 0 || strings.TrimSpace(task.CA) != "zotrus" {
		failKey(c, http.StatusBadRequest, "api.error.zotrus_not_waiting")
		return
	}
	if resume && task.Status != "waiting_dns" {
		failKey(c, http.StatusBadRequest, "api.error.zotrus_not_waiting")
		return
	}
	if !resume {
		if err := s.Manager.ResetZotrusOrder(task.ID); err != nil {
			failErr(c, http.StatusInternalServerError, err)
			return
		}
	}
	logKey := "log.task.zotrus_resumed"
	if !resume {
		logKey = "log.task.zotrus_reset"
	}
	s.addLog(c, "task", id, "info", logKey, map[string]any{"name": task.Name})
	snapshot := *task
	s.goSafe("task-zotrus", func() {
		_ = s.Manager.RunTaskWithOptions(id, "task.trigger.manual", service.RunOptions{
			ForceIssue:   true,
			ResumeZotrus: resume,
			Task:         &snapshot,
		})
	})
	messageKey := "api.ok.zotrus_started"
	if resume {
		messageKey = "api.ok.zotrus_verifying"
	}
	ok(c, gin.H{"message": i18n.T(locale(c), messageKey, nil)})
}
