package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lactssl/internal/i18n"
	"lactssl/internal/model"
	"lactssl/internal/ratelimit"
	"lactssl/internal/store"
)

type systemLogItem struct {
	ID        int64          `json:"id"`
	Kind      string         `json:"kind,omitempty"`
	Action    string         `json:"action,omitempty"`
	Result    string         `json:"result,omitempty"`
	RefType   string         `json:"ref_type,omitempty"`
	RefID     int64          `json:"ref_id,omitempty"`
	Level     string         `json:"level"`
	Component string         `json:"component"`
	Message   string         `json:"message"`
	Fields    map[string]any `json:"fields,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
}

// listSystemLogs 分页查询系统日志，支持类型、级别、组件、关键字与时间范围筛选。
func (s *Server) listSystemLogs(c *gin.Context) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	size, _ := strconv.Atoi(c.DefaultQuery("size", "50"))
	if page < 1 {
		page = 1
	}
	// 每页条数不设上限，由前端自行控制；这里只兜底非法值。
	if size < 1 {
		size = 50
	}
	filter, err := parseSystemLogFilter(c)
	if err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	list, total, err := s.Store.ListSystemLogs(filter, size, (page-1)*size)
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	items := make([]systemLogItem, 0, len(list))
	for _, entry := range list {
		items = append(items, systemLogItem{
			ID:        entry.ID,
			Kind:      entry.Kind,
			Action:    entry.Action,
			Result:    entry.Result,
			RefType:   entry.RefType,
			RefID:     entry.RefID,
			Level:     entry.Level,
			Component: entry.Component,
			Message:   localize(c, entry.Message),
			Fields:    parseSystemLogFields(entry.Fields),
			CreatedAt: entry.CreatedAt,
		})
	}
	components, err := s.Store.SystemLogComponents()
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	ok(c, gin.H{
		"items":          items,
		"total":          total,
		"page":           page,
		"size":           size,
		"components":     components,
		"retention_days": s.Store.LogRetentionDays,
		"max_rows":       s.Store.LogMaxRows,
		// enabled 表示是否仍在把进程日志写入数据库。
		"enabled": s.SystemLogEnabled,
	})
}

// clearSystemLogs 清空系统日志。该操作写入操作日志，便于事后追溯。
func (s *Server) clearSystemLogs(c *gin.Context) {
	clearLogsWithAudit(s, c, clearLogSpec{
		rateRule: ratelimit.SystemLogClear,
		rateKey:  "system-logs:clear:",
		auditKey: "log.settings.system_logs_cleared",
		clear:    s.Store.ClearSystemLogs,
	})
}

// clearNotifyLogs 清空通知日志（通知投递执行记录）。该操作写入操作日志，便于事后追溯。
func (s *Server) clearNotifyLogs(c *gin.Context) {
	clearLogsWithAudit(s, c, clearLogSpec{
		rateRule: ratelimit.NotifyLogClear,
		rateKey:  "notify-logs:clear:",
		auditKey: "log.settings.notify_logs_cleared",
		clear:    s.Store.ClearNotifyLogs,
	})
}

// parseSystemLogFilter 解析「系统日志」页面的筛选参数。
func parseSystemLogFilter(c *gin.Context) (store.SystemLogFilter, error) {
	filter := store.SystemLogFilter{
		Kind:      strings.ToLower(strings.TrimSpace(c.Query("kind"))),
		Level:     strings.ToLower(strings.TrimSpace(c.Query("level"))),
		Component: strings.TrimSpace(c.Query("component")),
		Query:     strings.TrimSpace(c.Query("q")),
	}
	if filter.Kind != "" && filter.Kind != model.LogKindExecution && filter.Kind != model.LogKindProcess {
		return filter, i18n.E("api.error.invalid_params")
	}
	if filter.Level == "warning" {
		filter.Level = "warn"
	}
	if filter.Level != "" && !validSystemLogLevel(filter.Level) {
		return filter, i18n.E("api.error.invalid_params")
	}
	if filter.Component != "" && !validSystemLogComponent(filter.Component) {
		return filter, i18n.E("api.error.invalid_params")
	}
	if len([]rune(filter.Query)) > 100 {
		return filter, i18n.E("api.error.invalid_params")
	}
	from, hasFrom, err := parseLogTime(c.Query("from"))
	if err != nil {
		return filter, i18n.E("api.error.logs_time_invalid")
	}
	if hasFrom {
		filter.From = &from
	}
	to, hasTo, err := parseLogTime(c.Query("to"))
	if err != nil {
		return filter, i18n.E("api.error.logs_time_invalid")
	}
	if hasTo {
		filter.To = &to
	}
	if filter.From != nil && filter.To != nil && !filter.From.Before(*filter.To) {
		return filter, i18n.E("api.error.logs_time_invalid")
	}
	return filter, nil
}

func validSystemLogLevel(level string) bool {
	switch level {
	case "debug", "info", "success", "warn", "error":
		return true
	}
	return false
}

func validSystemLogComponent(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for _, char := range value {
		switch {
		case char >= 'a' && char <= 'z':
		case char >= 'A' && char <= 'Z':
		case char >= '0' && char <= '9':
		case char == '-', char == '_', char == '.':
		default:
			return false
		}
	}
	return true
}

func parseSystemLogFields(raw string) map[string]any {
	if raw == "" {
		return nil
	}
	fields := make(map[string]any)
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		return map[string]any{"_raw": raw}
	}
	if len(fields) == 0 {
		return nil
	}
	return fields
}
