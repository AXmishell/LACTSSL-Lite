package api

import (
	"errors"
	"io"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lactssl/internal/model"
	"lactssl/internal/ratelimit"
	"lactssl/internal/service"
)

// ---------------------------- 凭据可用性验证 ----------------------------

type verifyDNSBody struct {
	Domain string `json:"domain"`
	Mode   string `json:"mode"`
}

type verifyDeployBody struct {
	DeployConfig map[string]string `json:"deploy_config"`
	Mode         string            `json:"mode"`
}

// verifyDeployTargetBody 是无凭据部署目标的验证请求。
type verifyDeployTargetBody struct {
	DeployType   string            `json:"deploy_type"`
	DeployConfig map[string]string `json:"deploy_config"`
	Mode         string            `json:"mode"`
}

func (s *Server) verifyRateLimit(c *gin.Context, key string) bool {
	if allowed, wait := s.allow(ratelimit.CredentialVerify, key); !allowed {
		rateLimited(c, wait)
		return false
	}
	if allowed, wait := s.allow(ratelimit.CredentialVerifyClient, "verify:client:"+s.clientRateKey(c)); !allowed {
		rateLimited(c, wait)
		return false
	}
	return true
}

func verifyStatusOf(result service.VerifyResult) string {
	unsupported := false
	for _, check := range result.Checks {
		switch check.Status {
		case service.VerifyStatusFailed, service.VerifyStatusError:
			return "failed"
		case service.VerifyStatusUnsupported:
			unsupported = true
		}
	}
	if result.OK {
		return "ok"
	}
	if unsupported {
		return "unsupported"
	}
	return "failed"
}

// defaultDNSVerifyDomain 在用户未填写测试域名时，取该账户已启用的域名绑定。
// 绑定声明的 zone 就是账户允许管理的范围，比任务域名更可靠；没有绑定时返回空，
// 由服务层降级为仅校验权限，避免用未声明的 zone 做写入测试。
func (s *Server) defaultDNSVerifyDomain(accountID int64) string {
	bindings, err := s.Store.ListDNSZoneBindingsByAccount(accountID)
	if err != nil {
		return ""
	}
	for _, binding := range bindings {
		if !binding.Enabled {
			continue
		}
		if zone := strings.TrimSpace(binding.Zone); zone != "" {
			return zone
		}
	}
	return ""
}

func (s *Server) verifyDNSAccount(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	var body verifyDNSBody
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	if !s.verifyRateLimit(c, "verify:dns:"+strconv.FormatInt(id, 10)) {
		return
	}
	account, err := s.Store.GetDNSAccount(id)
	if err != nil {
		failKey(c, http.StatusNotFound, "api.error.dns_account_not_found")
		return
	}
	domain := strings.TrimSpace(body.Domain)
	if domain == "" {
		domain = s.defaultDNSVerifyDomain(account.ID)
	}
	result := s.Manager.VerifyDNSAccount(c.Request.Context(), locale(c), strconv.FormatInt(account.ID, 10), account.Provider, account.Config, domain, body.Mode)
	s.persistDNSVerify(c, account, result)
	ok(c, result)
}

func (s *Server) persistDNSVerify(c *gin.Context, account *model.DNSAccount, result service.VerifyResult) {
	status := verifyStatusOf(result)
	var at *time.Time
	if !result.VerifiedAt.IsZero() {
		verifiedAt := result.VerifiedAt
		at = &verifiedAt
	}
	message := truncateText(result.Message, 800)
	if err := s.Store.SetDNSAccountVerification(account.ID, status, message, result.Mode, at); err != nil {
		s.logger().Warn("保存 DNS 账户验证结果失败", "account", account.ID, "error", err)
	}
	if result.OK {
		s.addLog(c, "dns", account.ID, "info", "log.dns.verify_success", map[string]any{"name": account.Name, "mode": result.Mode})
		return
	}
	s.addLog(c, "dns", account.ID, "warning", "log.dns.verify_failed", map[string]any{"name": account.Name, "message": message})
}

func (s *Server) verifyDeployAccount(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	var body verifyDeployBody
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	if !s.verifyRateLimit(c, "verify:deploy:"+strconv.FormatInt(id, 10)) {
		return
	}
	account, err := s.Store.GetDeployAccount(id)
	if err != nil {
		failKey(c, http.StatusNotFound, "api.error.deploy_account_not_found")
		return
	}
	deployCfg := body.DeployConfig
	if def, found := service.DeployTypeInfo(account.Type); found {
		deployCfg = service.FilterDeployConfig(def, deployCfg)
	}
	result := s.Manager.VerifyDeployAccount(c.Request.Context(), locale(c), account.Type, account.Config, deployCfg, body.Mode, account)
	s.persistDeployVerify(c, account, result)
	ok(c, result)
}

// verifyDeployTarget 验证无凭据部署目标（local）的部署参数。
// 该目标没有 deploy_accounts 行，因此不写入验证状态。
func (s *Server) verifyDeployTarget(c *gin.Context) {
	var body verifyDeployTargetBody
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	deployType := strings.ToLower(strings.TrimSpace(body.DeployType))
	def, found := service.DeployTypeInfo(deployType)
	if !found {
		failKey(c, http.StatusBadRequest, "api.error.deploy_type_unsupported")
		return
	}
	if !def.Credentialless {
		failKey(c, http.StatusBadRequest, "api.error.deploy_type_no_credential")
		return
	}
	if !s.verifyRateLimit(c, "verify:deploy:type:"+def.Value) {
		return
	}
	deployCfg := service.FilterDeployConfig(def, body.DeployConfig)
	result := s.Manager.VerifyDeployAccount(c.Request.Context(), locale(c), def.Value, nil, deployCfg, body.Mode, nil)
	ok(c, result)
}

func (s *Server) persistDeployVerify(c *gin.Context, account *model.DeployAccount, result service.VerifyResult) {
	status := verifyStatusOf(result)
	var at *time.Time
	if !result.VerifiedAt.IsZero() {
		verifiedAt := result.VerifiedAt
		at = &verifiedAt
	}
	message := truncateText(result.Message, 800)
	if err := s.Store.SetDeployAccountVerification(account.ID, status, message, result.Mode, at); err != nil {
		s.logger().Warn("保存目标凭据验证结果失败", "account", account.ID, "error", err)
	}
	if result.OK {
		s.addLog(c, "deploy", account.ID, "info", "log.deploy.verify_success", map[string]any{"name": account.Name, "mode": result.Mode})
		return
	}
	s.addLog(c, "deploy", account.ID, "warning", "log.deploy.verify_failed", map[string]any{"name": account.Name, "message": message})
}

// 验证结果会写入账户表；更新配置时清空旧结论，避免“验证通过”指向旧凭据。
func resetDNSVerifyIfChanged(item *model.DNSAccount, provider string, cfg map[string]string) {
	if item.Provider == provider && maps.Equal(item.Config, cfg) {
		return
	}
	item.VerifyStatus = ""
	item.VerifyMessage = ""
	item.VerifyMode = ""
	item.VerifiedAt = nil
}

func resetDeployVerifyIfChanged(item *model.DeployAccount, accountType string, cfg map[string]string) {
	if item.Type == accountType && maps.Equal(item.Config, cfg) {
		return
	}
	item.VerifyStatus = ""
	item.VerifyMessage = ""
	item.VerifyMode = ""
	item.VerifiedAt = nil
}
