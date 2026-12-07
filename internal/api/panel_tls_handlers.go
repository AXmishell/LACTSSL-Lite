package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lactssl/internal/paneltls"
	"lactssl/internal/ratelimit"
)

// panelTLSResponse 汇总面板 TLS 状态。私钥与证书 PEM 不回传，避免敏感内容
// 通过状态接口反复暴露。
func (s *Server) panelTLSResponse(restarting bool) gin.H {
	status := paneltls.Status{}
	if s.PanelTLS != nil {
		status = s.PanelTLS.Status()
	}
	return gin.H{
		"enabled":         status.Enabled,
		"active":          status.Active,
		"source":          status.Source,
		"certificate":     status.Certificate,
		"acme":            status.ACME,
		"updated_at":      status.UpdatedAt,
		"config_file_tls": strings.TrimSpace(s.ConfigTLSCert) != "",
		"restarting":      restarting,
	}
}

// getPanelTLS 返回面板 HTTPS 配置与证书元数据。
func (s *Server) getPanelTLS(c *gin.Context) {
	if s.PanelTLS == nil {
		failKey(c, http.StatusServiceUnavailable, "api.error.panel_tls_unavailable")
		return
	}
	ok(c, s.panelTLSResponse(false))
}

// requirePanelTLSWrite 校验面板 TLS 修改权限。配置文件中已显式设置
// server.tls 时，设置页修改不会生效，直接拒绝以避免误导。
// 面板 HTTPS 的启用/关闭与证书维护属于常规管理操作，不再要求会话再认证。
func (s *Server) requirePanelTLSWrite(c *gin.Context) bool {
	if s.PanelTLS == nil {
		failKey(c, http.StatusServiceUnavailable, "api.error.panel_tls_unavailable")
		return false
	}
	if strings.TrimSpace(s.ConfigTLSCert) != "" {
		failKey(c, http.StatusConflict, "api.error.panel_tls_config_file")
		return false
	}
	return true
}

// clearHSTSOnDisable 在关闭 HTTPS 的响应中把 HSTS 有效期清零。
// 浏览器已经缓存一年 HSTS 时，如果直接切回 HTTP，后续访问会被浏览器强制
// 升级到 HTTPS 而无法连接；清零指令必须通过当前 HTTPS 响应下发才能生效。
func (s *Server) clearHSTSOnDisable(c *gin.Context, enabled bool) {
	if !enabled && s.sessionCookieSecure(c) {
		c.Header("Strict-Transport-Security", "max-age=0")
	}
}

// schedulePanelTLSReload 在响应发送完成后重建 HTTP 监听器。
// 与恢复备份类似，延迟一小段时间，确保当前响应先到达客户端。
func (s *Server) schedulePanelTLSReload() {
	if s.ReloadHTTP == nil {
		return
	}
	s.goSafe("panel-tls-reload", func() {
		time.Sleep(1500 * time.Millisecond)
		s.ReloadHTTP()
	})
}

// updatePanelTLSManual 保存手动填写的证书链与私钥。
func (s *Server) updatePanelTLSManual(c *gin.Context) {
	if !s.requirePanelTLSWrite(c) {
		return
	}
	var body struct {
		Enabled *bool  `json:"enabled"`
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	if strings.TrimSpace(body.CertPEM) == "" || strings.TrimSpace(body.KeyPEM) == "" {
		failKey(c, http.StatusBadRequest, "api.error.panel_tls_cert_required")
		return
	}
	enabled := s.PanelTLS.Enabled()
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	_, restart, err := s.PanelTLS.ApplyManual(enabled, body.CertPEM, body.KeyPEM)
	if err != nil {
		failKey(c, http.StatusBadRequest, "api.error.panel_tls_cert_invalid", "error", err.Error())
		return
	}
	s.clearHSTSOnDisable(c, enabled)
	ok(c, s.panelTLSResponse(restart))
	if restart {
		s.schedulePanelTLSReload()
	}
}

// issuePanelTLSACME 使用项目已有 ACME 能力申请面板证书。
func (s *Server) issuePanelTLSACME(c *gin.Context) {
	if !s.requirePanelTLSWrite(c) {
		return
	}
	if allowed, wait := s.allow(ratelimit.PanelTLSIssue, "panel-tls:"+s.clientRateKey(c)); !allowed {
		rateLimited(c, wait)
		return
	}
	var body struct {
		Domains      []string `json:"domains"`
		CA           string   `json:"ca"`
		KeyType      string   `json:"key_type"`
		DNSAccountID int64    `json:"dns_account_id"`
		AutoRenew    *bool    `json:"auto_renew"`
		RenewDays    int      `json:"renew_days"`
		Enabled      *bool    `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	autoRenew := true
	if body.AutoRenew != nil {
		autoRenew = *body.AutoRenew
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	cfg, err := paneltls.ValidateACMEConfig(paneltls.ACMEConfig{
		Domains:      body.Domains,
		CA:           body.CA,
		KeyType:      body.KeyType,
		DNSAccountID: body.DNSAccountID,
		AutoRenew:    autoRenew,
		RenewDays:    body.RenewDays,
		Challenge:    "dns01",
	})
	if err != nil {
		failKey(c, http.StatusBadRequest, "api.error.panel_tls_acme_invalid", "error", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 10*time.Minute)
	defer cancel()
	_, restart, err := s.PanelTLS.IssueACME(ctx, cfg, enabled)
	if err != nil {
		if strings.Contains(err.Error(), "another panel certificate request") {
			failKey(c, http.StatusConflict, "api.error.panel_tls_busy")
			return
		}
		failErr(c, http.StatusBadRequest, err)
		return
	}
	s.clearHSTSOnDisable(c, enabled)
	ok(c, s.panelTLSResponse(restart))
	if restart {
		s.schedulePanelTLSReload()
	}
}

// setPanelTLSEnabled 切换面板 HTTPS 开关，保留已保存的证书供再次启用。
func (s *Server) setPanelTLSEnabled(c *gin.Context) {
	if !s.requirePanelTLSWrite(c) {
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Enabled == nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	_, restart, err := s.PanelTLS.SetEnabled(*body.Enabled)
	if err != nil {
		if strings.Contains(err.Error(), "certificate is required") {
			failKey(c, http.StatusBadRequest, "api.error.panel_tls_cert_required")
			return
		}
		failErr(c, http.StatusBadRequest, err)
		return
	}
	s.clearHSTSOnDisable(c, *body.Enabled)
	ok(c, s.panelTLSResponse(restart))
	if restart {
		s.schedulePanelTLSReload()
	}
}
