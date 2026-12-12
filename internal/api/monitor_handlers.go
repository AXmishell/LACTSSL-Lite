package api

import (
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lactssl/internal/i18n"
	"lactssl/internal/model"
	"lactssl/internal/ratelimit"
)

func (s *Server) listMonitors(c *gin.Context) {
	list, err := s.Store.ListMonitors()
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	for index := range list {
		list[index].Message = localize(c, list[index].Message)
	}
	ok(c, list)
}

// monitorConnection 是证书详情中的 TLS 连接信息。
type monitorConnection struct {
	TLSVersion  string    `json:"tls_version"`
	CipherSuite string    `json:"cipher_suite"`
	ALPN        string    `json:"alpn"`
	RemoteAddr  string    `json:"remote_addr"`
	ServerName  string    `json:"server_name"`
	SnapshotAt  time.Time `json:"snapshot_at"`
}

// monitorTrust 是证书详情中的主机名/证书链信任结果。
type monitorTrust struct {
	ChainChecked  bool   `json:"chain_checked"`
	ChainOK       bool   `json:"chain_ok"`
	ChainError    string `json:"chain_error"`
	HostnameOK    bool   `json:"hostname_ok"`
	HostnameError string `json:"hostname_error"`
}

// getMonitorDetail 返回监控项及其最近一次成功握手保存的证书快照。
// 只读本地快照，不会触发任何外拨请求。
func (s *Server) getMonitorDetail(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	monitor, err := s.Store.GetMonitorDetail(id)
	if err != nil {
		failKey(c, http.StatusNotFound, "api.error.monitor_not_found")
		return
	}
	monitor.Message = localize(c, monitor.Message)

	detail := gin.H{
		"monitor":       monitor,
		"certificate":   nil,
		"connection":    monitorConnection{},
		"trust":         monitorTrust{},
		"stale":         false,
		"fullchain_pem": "",
	}
	// 尚无成功快照时返回空详情，前端可按需显示“暂无数据”。
	if monitor.CertPEM == "" {
		ok(c, detail)
		return
	}

	analysis, err := analyzePEM(monitor.CertPEM, locale(c))
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	var meta model.MonitorCertMeta
	if monitor.CertMeta != "" {
		if err := json.Unmarshal([]byte(monitor.CertMeta), &meta); err != nil {
			failErr(c, http.StatusInternalServerError, err)
			return
		}
	}
	// 快照时间早于最近检查时间说明本次检查未能刷新快照（例如连接失败），
	// 详情来自上一次成功结果；SnapshotAt 为零值时同样视为过期。
	stale := monitor.LastCheckAt != nil && meta.SnapshotAt.Before(*monitor.LastCheckAt)

	detail["certificate"] = analysis
	detail["connection"] = monitorConnection{
		TLSVersion:  meta.TLSVersion,
		CipherSuite: meta.CipherSuite,
		ALPN:        meta.ALPN,
		RemoteAddr:  meta.RemoteAddr,
		ServerName:  meta.ServerName,
		SnapshotAt:  meta.SnapshotAt,
	}
	detail["trust"] = monitorTrust{
		ChainChecked:  meta.ChainChecked,
		ChainOK:       meta.ChainOK,
		ChainError:    meta.ChainError,
		HostnameOK:    meta.HostnameOK,
		HostnameError: meta.HostnameError,
	}
	detail["stale"] = stale
	detail["fullchain_pem"] = monitor.CertPEM
	ok(c, detail)
}

type monitorBody struct {
	Name          string `json:"name"`
	Target        string `json:"target"`
	IntervalHours int    `json:"interval_hours"`
	Enabled       bool   `json:"enabled"`
}

func (b *monitorBody) normalize() error {
	b.Name = strings.TrimSpace(b.Name)
	b.Target = strings.TrimSpace(b.Target)
	if b.Target == "" {
		return i18n.E("api.error.monitor_target_required")
	}
	if b.Name == "" {
		b.Name = b.Target
	}
	if b.IntervalHours <= 0 {
		b.IntervalHours = 24
	}
	if b.IntervalHours < 1 || b.IntervalHours > 720 {
		return i18n.E("api.error.monitor_interval_range")
	}
	return nil
}

// monitorTargetHost 提取监控目标主机名，支持 URL、host:port 与裸域名/IP。
func monitorTargetHost(target string) string {
	target = strings.TrimSpace(target)
	if strings.Contains(target, "://") {
		if parsed, err := url.Parse(target); err == nil {
			return parsed.Hostname()
		}
		return ""
	}
	if host, _, err := net.SplitHostPort(target); err == nil {
		return host
	}
	return strings.Trim(target, "[]")
}

func (s *Server) createMonitor(c *gin.Context) {
	var body monitorBody
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	if err := body.normalize(); err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	monitor := &model.Monitor{
		Name:          body.Name,
		Target:        body.Target,
		IntervalHour:  body.IntervalHours,
		Enabled:       body.Enabled,
		AllowInternal: true,
	}
	if err := s.Store.CreateMonitor(monitor); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	s.addLog(c, "monitor", monitor.ID, "info", "log.monitor.created", map[string]any{"target": monitor.Target})
	if monitor.Enabled {
		s.goSafe("monitor-check", func() { _ = s.Manager.CheckMonitor(monitor.ID) })
	}
	ok(c, monitor)
}

func (s *Server) updateMonitor(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	monitor, err := s.Store.GetMonitor(id)
	if err != nil {
		failKey(c, http.StatusNotFound, "api.error.monitor_not_found")
		return
	}
	var body monitorBody
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	if err := body.normalize(); err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	monitor.Name = body.Name
	monitor.Target = body.Target
	monitor.IntervalHour = body.IntervalHours
	monitor.Enabled = body.Enabled
	monitor.AllowInternal = true
	if err := s.Store.UpdateMonitor(monitor); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	s.addLog(c, "monitor", monitor.ID, "info", "log.monitor.updated", map[string]any{"target": monitor.Target})
	if monitor.Enabled {
		s.goSafe("monitor-check", func() { _ = s.Manager.CheckMonitor(monitor.ID) })
	}
	ok(c, monitor)
}

func (s *Server) deleteMonitor(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	// 先读取监控项，删除后无法再取到 target 用于审计日志。
	monitor, _ := s.Store.GetMonitor(id)
	target := ""
	if monitor != nil {
		target = monitor.Target
	}
	if err := s.Store.DeleteMonitor(id); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	s.addLog(c, "monitor", id, "info", "log.monitor.deleted", map[string]any{"target": target})
	ok(c, gin.H{"message": i18n.T(locale(c), "api.ok.deleted", nil)})
}

func (s *Server) checkMonitor(c *gin.Context) {
	if allowed, wait := s.allow(ratelimit.MonitorCheck, "monitor:check:"+s.clientRateKey(c)); !allowed {
		rateLimited(c, wait)
		return
	}
	id, okID := parseID(c)
	if !okID {
		return
	}
	monitor, err := s.Store.GetMonitor(id)
	if err != nil {
		failKey(c, http.StatusNotFound, "api.error.monitor_not_found")
		return
	}
	s.addLog(c, "monitor", id, "info", "log.monitor.check_requested", map[string]any{"target": monitor.Target})
	s.goSafe("monitor-check", func() { _ = s.Manager.CheckMonitor(id) })
	ok(c, gin.H{"message": i18n.T(locale(c), "api.ok.monitor_check_started", nil)})
}
