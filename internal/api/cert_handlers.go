package api

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lactssl/internal/i18n"
	"lactssl/internal/model"
	"lactssl/internal/ratelimit"
	"lactssl/internal/service"
	"lactssl/internal/store"
)

func (s *Server) listCertificates(c *gin.Context) {
	list, err := s.Store.ListCertificates()
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	ok(c, list)
}

func (s *Server) getCertificate(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	cert, err := s.Store.GetCertificate(id)
	if err != nil {
		failKey(c, http.StatusNotFound, "api.error.cert_not_found")
		return
	}
	ok(c, cert)
}

func (s *Server) downloadCertificate(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	cert, err := s.Store.GetCertificate(id)
	if err != nil {
		failKey(c, http.StatusNotFound, "api.error.cert_not_found")
		return
	}
	kind := c.DefaultQuery("type", "fullchain")
	if strings.HasPrefix(kind, "sm2") && cert.SM2Bundle == nil {
		failKey(c, http.StatusBadRequest, "service.sm2.bundle_missing")
		return
	}
	if kind == "sm2-bundle" {
		s.downloadSM2Bundle(c, cert)
		return
	}
	if (kind == "key" || strings.HasSuffix(kind, "-key")) && !certificateKeyAvailable(cert, kind) {
		failKey(c, http.StatusBadRequest, "api.error.cert_key_unavailable")
		return
	}
	if kind == "key" || strings.HasSuffix(kind, "-key") {
		user := getUser(c)
		if user == nil {
			failKey(c, http.StatusUnauthorized, "api.error.unauthorized")
			return
		}
		if allowed, wait := s.allow(ratelimit.CertKeyExport, "certkeyexport:"+fmt.Sprintf("%d", user.ID)); !allowed {
			rateLimited(c, wait)
			return
		}
	}
	var content, suffix string
	switch kind {
	case "key":
		content, suffix = cert.KeyPEM, "key"
	case "cert":
		content, suffix = cert.CertPEM, "crt"
	case "sm2-sign":
		content, suffix = sm2BundleCertPEM(cert, true), "sm2-sign.crt"
	case "sm2-enc":
		content, suffix = sm2BundleCertPEM(cert, false), "sm2-enc.crt"
	case "sm2-sign-key":
		content, suffix = sm2BundleKeyPEM(cert, true), "sm2-sign.key"
	case "sm2-enc-key":
		content, suffix = sm2BundleKeyPEM(cert, false), "sm2-enc.key"
	default:
		content, suffix = cert.FullchainPEM, "fullchain.crt"
	}
	if strings.TrimSpace(content) == "" {
		failKey(c, http.StatusBadRequest, "api.error.cert_key_unavailable")
		return
	}
	filename := fmt.Sprintf("%s-%s.%s", safeDownloadName(cert.PrimaryDomain), cert.NotAfter.Format("20060102"), suffix)
	c.Header("Content-Disposition", "attachment; filename=\""+filename+"\"")
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "application/x-pem-file; charset=utf-8", []byte(content))
}

// downloadSM2Bundle 把 ECC、SM2 签名、SM2 加密三套证书和私钥打包为 ZIP。
func (s *Server) downloadSM2Bundle(c *gin.Context, cert *model.Certificate) {
	if cert == nil || cert.SM2Bundle == nil {
		failKey(c, http.StatusBadRequest, "service.sm2.bundle_missing")
		return
	}
	if strings.TrimSpace(cert.KeyPEM) == "" || strings.TrimSpace(cert.SM2Bundle.SM2SignKeyPEM) == "" || strings.TrimSpace(cert.SM2Bundle.SM2EncKeyPEM) == "" {
		failKey(c, http.StatusBadRequest, "api.error.cert_key_unavailable")
		return
	}
	user := getUser(c)
	if user == nil {
		failKey(c, http.StatusUnauthorized, "api.error.unauthorized")
		return
	}
	if allowed, wait := s.allow(ratelimit.CertKeyExport, "certkeyexport:"+fmt.Sprintf("%d", user.ID)); !allowed {
		rateLimited(c, wait)
		return
	}

	domain := safeDownloadName(cert.PrimaryDomain)
	if domain == "" {
		domain = "certificate"
	}
	var buf bytes.Buffer
	archive := zip.NewWriter(&buf)
	files := []struct {
		name    string
		content string
	}{
		{domain + "-ecc.crt", cert.FullchainPEM},
		{domain + "-ecc.key", cert.KeyPEM},
		{domain + "-sign.crt", sm2BundleCertPEM(cert, true)},
		{domain + "-sign.key", sm2BundleKeyPEM(cert, true)},
		{domain + "-enc.crt", sm2BundleCertPEM(cert, false)},
		{domain + "-enc.key", sm2BundleKeyPEM(cert, false)},
	}
	for _, file := range files {
		writer, err := archive.Create(file.name)
		if err != nil {
			_ = archive.Close()
			failErr(c, http.StatusInternalServerError, err)
			return
		}
		if _, err := io.WriteString(writer, file.content); err != nil {
			_ = archive.Close()
			failErr(c, http.StatusInternalServerError, err)
			return
		}
	}
	if err := archive.Close(); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	filename := fmt.Sprintf("%s-%s-sm2.zip", domain, cert.NotAfter.Format("20060102"))
	c.Header("Content-Disposition", "attachment; filename=\""+filename+"\"")
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "application/zip", buf.Bytes())
}

func certificateKeyAvailable(cert *model.Certificate, kind string) bool {
	if cert == nil {
		return false
	}
	if kind == "key" {
		return strings.TrimSpace(cert.KeyPEM) != ""
	}
	if cert.SM2Bundle == nil {
		return false
	}
	switch kind {
	case "sm2-sign-key":
		return strings.TrimSpace(cert.SM2Bundle.SM2SignKeyPEM) != ""
	case "sm2-enc-key":
		return strings.TrimSpace(cert.SM2Bundle.SM2EncKeyPEM) != ""
	}
	return false
}

func sm2BundleCertPEM(cert *model.Certificate, sign bool) string {
	if cert == nil || cert.SM2Bundle == nil {
		return ""
	}
	if sign {
		if strings.TrimSpace(cert.SM2Bundle.SM2SignFullchainPEM) != "" {
			return cert.SM2Bundle.SM2SignFullchainPEM
		}
		return cert.SM2Bundle.SM2SignCertPEM
	}
	if strings.TrimSpace(cert.SM2Bundle.SM2EncFullchainPEM) != "" {
		return cert.SM2Bundle.SM2EncFullchainPEM
	}
	return cert.SM2Bundle.SM2EncCertPEM
}

func sm2BundleKeyPEM(cert *model.Certificate, sign bool) string {
	if cert == nil || cert.SM2Bundle == nil {
		return ""
	}
	if sign {
		return cert.SM2Bundle.SM2SignKeyPEM
	}
	return cert.SM2Bundle.SM2EncKeyPEM
}

// getCertificatePEM 按需返回证书/私钥 PEM，避免详情接口默认携带私钥。
func (s *Server) getCertificatePEM(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	cert, err := s.Store.GetCertificate(id)
	if err != nil {
		failKey(c, http.StatusNotFound, "api.error.cert_not_found")
		return
	}
	kind := c.DefaultQuery("type", "fullchain")
	if strings.HasPrefix(kind, "sm2") && cert.SM2Bundle == nil {
		failKey(c, http.StatusBadRequest, "service.sm2.bundle_missing")
		return
	}
	if kind == "key" || strings.HasSuffix(kind, "-key") {
		user := getUser(c)
		if user == nil {
			failKey(c, http.StatusUnauthorized, "api.error.unauthorized")
			return
		}
		if allowed, wait := s.allow(ratelimit.CertKeyView, "certkeyview:"+fmt.Sprintf("%d", user.ID)); !allowed {
			rateLimited(c, wait)
			return
		}
	}
	var content string
	switch kind {
	case "key":
		content = cert.KeyPEM
	case "cert":
		content = cert.CertPEM
	case "sm2-sign":
		content = sm2BundleCertPEM(cert, true)
	case "sm2-enc":
		content = sm2BundleCertPEM(cert, false)
	case "sm2-sign-key":
		content = sm2BundleKeyPEM(cert, true)
	case "sm2-enc-key":
		content = sm2BundleKeyPEM(cert, false)
	default:
		kind = "fullchain"
		content = cert.FullchainPEM
	}
	if strings.TrimSpace(content) == "" {
		failKey(c, http.StatusBadRequest, "api.error.cert_key_unavailable")
		return
	}
	c.Header("Cache-Control", "no-store")
	ok(c, gin.H{"type": kind, "content": content})
}

func (s *Server) deleteCertificate(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	if err := s.Store.DeleteCertificate(id); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	s.Store.AddLogKey("cert", id, "warning", "log.cert.deleted", nil)
	ok(c, gin.H{"message": i18n.T(locale(c), "api.ok.deleted", nil)})
}

// certCleanupBody 描述一键清理证书的请求条件。
type certCleanupBody struct {
	Scope             string `json:"scope"`
	Status            string `json:"status"`
	ExpiredDays       int    `json:"expired_days"`
	RevokedDays       int    `json:"revoked_days"`
	OlderThanDays     int    `json:"older_than_days"`
	Domain            string `json:"domain"`
	Keyword           string `json:"keyword"`
	CA                string `json:"ca"`
	Issuer            string `json:"issuer"`
	Source            string `json:"source"`
	KeepLatestPerTask bool   `json:"keep_latest_per_task"`
	KeepLatest        bool   `json:"keep_latest"`
}

// filter 校验请求条件并转换为数据层筛选条件。
func (b certCleanupBody) filter() (store.CertCleanupFilter, bool) {
	scope := strings.ToLower(strings.TrimSpace(b.Scope))
	if scope == "" {
		scope = strings.ToLower(strings.TrimSpace(b.Status))
	}
	if scope == "" {
		scope = "expired"
	}
	switch scope {
	case "expired", "revoked", "valid", "all":
	default:
		return store.CertCleanupFilter{}, false
	}
	domain := strings.TrimSpace(b.Domain)
	if domain == "" {
		domain = strings.TrimSpace(b.Keyword)
	}
	ca := strings.TrimSpace(b.CA)
	if ca == "" {
		ca = strings.TrimSpace(b.Issuer)
	}
	return store.CertCleanupFilter{
		Scope:             scope,
		ExpiredDays:       max(b.ExpiredDays, 0),
		RevokedDays:       max(b.RevokedDays, 0),
		OlderThanDays:     max(b.OlderThanDays, 0),
		Domain:            domain,
		CA:                ca,
		Source:            strings.TrimSpace(b.Source),
		KeepLatestPerTask: b.KeepLatestPerTask || b.KeepLatest,
	}, true
}

// parseCertCleanupBody 解析清理请求，空请求体按默认条件处理。
func parseCertCleanupBody(c *gin.Context) (certCleanupBody, bool) {
	var body certCleanupBody
	if err := c.ShouldBindJSON(&body); err != nil && !errors.Is(err, io.EOF) {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return body, false
	}
	return body, true
}

// cleanupCertificates 一键清理证书。默认仅删除已过期证书，可叠加时间、域名、CA、来源等条件。
func (s *Server) cleanupCertificates(c *gin.Context) {
	body, okBody := parseCertCleanupBody(c)
	if !okBody {
		return
	}
	filter, okFilter := body.filter()
	if !okFilter {
		failKey(c, http.StatusBadRequest, "api.error.invalid_cleanup_scope")
		return
	}

	now := time.Now()
	deleted, err := s.Store.CleanupCertificates(filter, now)
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if deleted > 0 {
		s.Store.AddLogKey("cert", 0, "warning", "log.cert.cleaned", map[string]any{"count": deleted})
	}
	ok(c, gin.H{
		"deleted": deleted,
		"count":   deleted,
		"message": i18n.T(locale(c), "api.ok.certs_cleaned", map[string]any{"count": deleted}),
	})
}

func (s *Server) listDeployments(c *gin.Context) {
	list, err := s.Store.ListDeployRecords(200)
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	for index := range list {
		list[index].Message = localize(c, list[index].Message)
	}
	ok(c, list)
}

// clearDeployments 清空部署记录。清理属于破坏性操作，需单独限流并写入操作日志。
func (s *Server) clearDeployments(c *gin.Context) {
	user := getUser(c)
	if user == nil {
		failKey(c, http.StatusUnauthorized, "api.error.unauthorized")
		return
	}
	if allowed, wait := s.allow(ratelimit.DeploymentsClear, "deployments:clear:"+strconv.FormatInt(user.ID, 10)); !allowed {
		rateLimited(c, wait)
		return
	}
	count, err := s.Store.ClearDeployRecords()
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if count > 0 {
		s.Store.AddLogKey("deploy", 0, "warning", "log.deploy.records_cleared", map[string]any{"count": count})
	}
	ok(c, gin.H{"deleted": count})
}

type deployTargetBody struct {
	// DeployType 用于无凭据目标（local）；与 DeployAccountID 互斥。
	DeployType      string            `json:"deploy_type"`
	DeployAccountID int64             `json:"deploy_account_id"`
	DeployConfig    map[string]string `json:"deploy_config"`
	// Force 为 true 时跳过站点匹配，按用户填写值或证书域名强制部署。
	Force bool `json:"force"`
}

// resolveDeployTarget 解析单个部署目标。
// ID>0 时查询目标凭据并校验类型；ID==0 且 deploy_type 为无凭据类型时
// 构造临时账号，不访问 deploy_accounts。历史 local 凭据同样转换为直连目标。
func (s *Server) resolveDeployTarget(cert *model.Certificate, target deployTargetBody, taskConfigs map[int64]map[string]string, current i18n.Locale) (*model.DeployAccount, service.ProviderDef, map[string]string, error) {
	deployType := strings.ToLower(strings.TrimSpace(target.DeployType))
	if deployType != "" {
		def, found := service.DeployTypeInfo(deployType)
		if !found {
			return nil, service.ProviderDef{}, nil, i18n.E("api.error.deploy_type_unsupported")
		}
		if def.Credentialless {
			if target.DeployAccountID != 0 {
				return nil, service.ProviderDef{}, nil, i18n.E("task.error.deploy_target_conflict")
			}
			deployCfg := service.FilterDeployConfig(def, target.DeployConfig)
			if len(deployCfg) == 0 {
				// 手动部署 local 时允许沿用任务中同类型节点的参数。
				deployCfg = s.taskCredentiallessDeployConfig(cert, def.Value)
			}
			return service.CredentiallessDeployAccount(def, current), def, deployCfg, nil
		}
	}

	if target.DeployAccountID <= 0 {
		return nil, service.ProviderDef{}, nil, i18n.E("api.error.deploy_account_not_found")
	}
	account, err := s.Store.GetDeployAccount(target.DeployAccountID)
	if err != nil {
		return nil, service.ProviderDef{}, nil, i18n.E("api.error.deploy_account_not_found")
	}
	def, found := service.DeployTypeInfo(account.Type)
	if !found {
		return account, service.ProviderDef{}, nil, i18n.E("api.error.deploy_type_unsupported")
	}
	if deployType != "" && !strings.EqualFold(strings.TrimSpace(account.Type), deployType) {
		return account, def, nil, i18n.E("task.error.deploy_type_mismatch")
	}
	if def.Credentialless {
		// 历史 local 凭据：按直连目标处理，保留凭据配置作为参数兜底。
		deployCfg := service.FilterDeployConfig(def, target.DeployConfig)
		if len(deployCfg) == 0 {
			deployCfg = service.FilterDeployConfig(def, taskConfigs[target.DeployAccountID])
		}
		if len(deployCfg) == 0 {
			deployCfg = service.ExtractDeployConfig(def, account.Config)
		}
		temp := service.CredentiallessDeployAccount(def, current)
		temp.Config = account.Config
		return temp, def, deployCfg, nil
	}
	deployCfg := target.DeployConfig
	if len(deployCfg) == 0 {
		deployCfg = taskConfigs[target.DeployAccountID]
	}
	deployCfg = service.FilterDeployConfig(def, deployCfg)
	// 兼容旧数据：凭据中仍保留部署参数时作为兜底。
	if len(deployCfg) == 0 {
		deployCfg = service.ExtractDeployConfig(def, account.Config)
	}
	return account, def, deployCfg, nil
}

// taskCredentiallessDeployConfig 返回证书所属任务中同类型无凭据部署节点的参数。
// local 节点可能不止一个，因此按类型和节点本身读取，不能使用账号 ID 索引。
func (s *Server) taskCredentiallessDeployConfig(cert *model.Certificate, deployType string) map[string]string {
	if cert == nil || cert.TaskID <= 0 {
		return nil
	}
	task, err := s.Store.GetTask(cert.TaskID)
	if err != nil {
		return nil
	}
	for _, node := range task.EffectivePipeline() {
		if node.Type != model.PipelineDeploy || !node.Enabled {
			continue
		}
		nodeType := strings.TrimSpace(node.Config.DeployType)
		if nodeType == "" && node.Config.DeployAccountID > 0 {
			if account, err := s.Store.GetDeployAccount(node.Config.DeployAccountID); err == nil && account != nil {
				if def, found := service.DeployTypeInfo(account.Type); found && def.Credentialless {
					nodeType = def.Value
				}
			}
		}
		if strings.EqualFold(nodeType, deployType) {
			return node.Config.DeployConfig
		}
	}
	return nil
}

func (s *Server) deployCertificate(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	// 部署可能执行本地/远程命令，必须由已登录管理员显式触发。
	cert, err := s.Store.GetCertificate(id)
	if err != nil {
		failKey(c, http.StatusNotFound, "api.error.cert_not_found")
		return
	}
	// SM2 双证书不再整体拒绝：不支持的目标会在部署时只下发 ECC/RSA 主证书，
	// 并在部署记录与日志中明确提示。
	// ACME Server 签发的证书没有服务端私钥，部署插件通常需要
	// 私钥才能完成目标站点更新，这里统一拒绝，避免部分部署后才失败。
	if !cert.KeyAvailable {
		failKey(c, http.StatusBadRequest, "api.error.cert_key_unavailable")
		return
	}
	var body struct {
		DeployIDs []int64            `json:"deploy_ids"`
		Targets   []deployTargetBody `json:"targets"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	targets := body.Targets
	if len(targets) == 0 && len(body.DeployIDs) > 0 {
		// 兼容只提交目标凭据 ID 的旧客户端：从证书所属任务的部署节点补全参数。
		targets = s.deployTargetsFromTask(cert, body.DeployIDs)
	}
	if len(targets) == 0 {
		failKey(c, http.StatusBadRequest, "api.error.deploy_target_required")
		return
	}
	taskConfigs := s.taskDeployConfigs(cert)
	results := make([]gin.H, 0, len(targets))
	for _, target := range targets {
		account, _, deployCfg, err := s.resolveDeployTarget(cert, target, taskConfigs, locale(c))
		if err != nil {
			results = append(results, gin.H{
				"deploy_account_id": target.DeployAccountID,
				"name":              deployTargetDisplayName(locale(c), target),
				"success":           false,
				"message":           i18n.ErrorText(locale(c), err),
			})
			continue
		}
		results = append(results, s.deployToTarget(c, cert, account, deployCfg))
	}
	ok(c, gin.H{"results": results})
}

// deployTargetDisplayName 在目标解析失败时尽量展示可读名称。
func deployTargetDisplayName(current i18n.Locale, target deployTargetBody) string {
	if target.DeployAccountID <= 0 {
		if def, found := service.DeployTypeInfo(target.DeployType); found {
			return def.Localized(current).Label
		}
	}
	return i18n.T(current, "deploy.unknown_target", nil)
}

// deployToTarget 执行单个目标的部署，并写入部署记录与任务日志。
func (s *Server) deployToTarget(c *gin.Context, cert *model.Certificate, account *model.DeployAccount, deployCfg map[string]string) gin.H {
	result := gin.H{"deploy_account_id": account.ID, "name": account.Name, "success": true, "message": i18n.T(locale(c), "deploy.success", nil)}
	record := &model.DeployRecord{
		CertID:          cert.ID,
		DeployAccountID: account.ID,
		AccountName:     account.Name,
		TaskID:          cert.TaskID,
		Status:          "success",
		Message:         i18n.Encode("deploy.success_manual", nil),
	}
	fallbackSM2, err := s.Manager.DeployContextWithSM2Fallback(c.Request.Context(), cert, account, deployCfg)
	if err != nil {
		result["success"] = false
		result["message"] = i18n.ErrorText(locale(c), err)
		record.Status = "failed"
		record.Message = truncateText(i18n.EncodeError(err), 800)
		s.Store.AddLogKey("deploy", cert.TaskID, "error", "log.deploy.manual_failed", map[string]any{"account": account.Name, "message": i18n.ErrorText(locale(c), err)})
	} else if fallbackSM2 {
		result["message"] = i18n.T(locale(c), "deploy.success_sm2_fallback", nil)
		record.Message = i18n.Encode("deploy.success_sm2_fallback", nil)
		s.Store.AddLogKey("deploy", cert.TaskID, "warning", "log.deploy.sm2_fallback_ecc_only_manual", map[string]any{"account": account.Name})
	} else {
		s.Store.AddLogKey("deploy", cert.TaskID, "success", "log.deploy.manual_success", map[string]any{"account": account.Name})
	}
	_ = s.Store.CreateDeployRecord(record)
	return result
}

// taskDeployConfigs 返回证书所属任务中按目标凭据索引的部署参数。
func (s *Server) taskDeployConfigs(cert *model.Certificate) map[int64]map[string]string {
	out := make(map[int64]map[string]string)
	if cert.TaskID <= 0 {
		return out
	}
	task, err := s.Store.GetTask(cert.TaskID)
	if err != nil {
		return out
	}
	for _, node := range task.EffectivePipeline() {
		if node.Type == model.PipelineDeploy && node.Config.DeployAccountID > 0 {
			out[node.Config.DeployAccountID] = node.Config.DeployConfig
		}
	}
	return out
}

// deployTargetsFromTask 从证书所属任务流程中提取部署节点参数。
// 凭据节点按请求的账号 ID 过滤；无凭据直连节点（local）在请求包含 0 时返回，
// 并分别携带各自的 deploy_type/deploy_config，避免多个 local 节点共用
// 以 int64 为 key 的映射而互相覆盖。
//
// 任务迁移为直连 local 后，旧客户端可能仍提交迁移前的 local 账号 ID。
// 对未匹配到任何节点的请求 ID，会查询账号并在其为无凭据类型时回退为直连目标。
func (s *Server) deployTargetsFromTask(cert *model.Certificate, ids []int64) []deployTargetBody {
	targets := make([]deployTargetBody, 0, len(ids))
	if cert == nil || cert.TaskID <= 0 {
		return targets
	}
	requested := make(map[int64]bool, len(ids))
	for _, id := range ids {
		requested[id] = true
	}
	task, err := s.Store.GetTask(cert.TaskID)
	if err != nil {
		return targets
	}
	matched := make(map[int64]bool)
	// 已返回的直连节点参数按类型缓存，供旧账号 ID 回退使用。
	localConfigs := make(map[string]map[string]string)
	emittedLocal := make(map[string]bool)
	for _, node := range task.EffectivePipeline() {
		if node.Type != model.PipelineDeploy || !node.Enabled {
			continue
		}
		if node.Config.DeployAccountID > 0 {
			if !requested[node.Config.DeployAccountID] {
				continue
			}
			matched[node.Config.DeployAccountID] = true
			targets = append(targets, deployTargetBody{
				DeployAccountID: node.Config.DeployAccountID,
				DeployConfig:    node.Config.DeployConfig,
			})
			continue
		}
		deployType := strings.TrimSpace(node.Config.DeployType)
		if deployType != "" {
			key := strings.ToLower(deployType)
			if _, exists := localConfigs[key]; !exists {
				localConfigs[key] = node.Config.DeployConfig
			}
		}
		// local 等无凭据节点用 0 作为请求标记，参数来自各自节点。
		if !requested[0] {
			continue
		}
		if deployType != "" {
			emittedLocal[strings.ToLower(deployType)] = true
		}
		targets = append(targets, deployTargetBody{
			DeployType:   node.Config.DeployType,
			DeployConfig: node.Config.DeployConfig,
		})
	}
	// 旧客户端兼容：请求中未匹配任何节点的旧 local 账号 ID 转换为直连目标。
	fallback := make(map[int64]bool)
	for _, id := range ids {
		if id <= 0 || matched[id] || fallback[id] {
			continue
		}
		account, err := s.Store.GetDeployAccount(id)
		if err != nil || account == nil {
			continue
		}
		def, found := service.DeployTypeInfo(account.Type)
		if !found || !def.Credentialless {
			continue
		}
		key := strings.ToLower(def.Value)
		if emittedLocal[key] {
			// 同类型直连节点已返回，避免同一目标重复部署。
			continue
		}
		fallback[id] = true
		deployCfg := localConfigs[key]
		if len(deployCfg) == 0 {
			deployCfg = service.ExtractDeployConfig(def, account.Config)
		}
		targets = append(targets, deployTargetBody{
			DeployType:   def.Value,
			DeployConfig: service.FilterDeployConfig(def, deployCfg),
		})
	}
	return targets
}

func truncateText(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}

// ---------------------------- 证书分析 ----------------------------

type chainItem struct {
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	IsCA         bool      `json:"is_ca"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	Signature    string    `json:"signature_algorithm"`
	PublicKey    string    `json:"public_key"`
	SerialNumber string    `json:"serial_number"`
}

type certAnalysis struct {
	Subject            string      `json:"subject"`
	Issuer             string      `json:"issuer"`
	Serial             string      `json:"serial"`
	SignatureAlgorithm string      `json:"signature_algorithm"`
	PublicKeyAlgorithm string      `json:"public_key_algorithm"`
	KeyBits            int         `json:"key_bits"`
	NotBefore          time.Time   `json:"not_before"`
	NotAfter           time.Time   `json:"not_after"`
	DaysLeft           int         `json:"days_left"`
	DNSNames           []string    `json:"dns_names"`
	IsWildcard         bool        `json:"is_wildcard"`
	Chain              []chainItem `json:"chain"`
	Issues             []string    `json:"issues"`
	Level              string      `json:"level"`
	Score              int         `json:"score"`
	ValidityDays       int         `json:"validity_days"`
}

func (s *Server) analyzeCertificate(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	cert, err := s.Store.GetCertificate(id)
	if err != nil {
		failKey(c, http.StatusNotFound, "api.error.cert_not_found")
		return
	}
	kind := c.DefaultQuery("type", "fullchain")
	var analysis *certAnalysis
	switch kind {
	case "sm2-sign":
		if cert.SM2Bundle == nil {
			failKey(c, http.StatusBadRequest, "service.sm2.bundle_missing")
			return
		}
		analysis, err = analyzeSM2PEM(sm2BundleCertPEM(cert, true), locale(c))
	case "sm2-enc":
		if cert.SM2Bundle == nil {
			failKey(c, http.StatusBadRequest, "service.sm2.bundle_missing")
			return
		}
		analysis, err = analyzeSM2PEM(sm2BundleCertPEM(cert, false), locale(c))
	default:
		analysis, err = analyzePEM(cert.FullchainPEM, locale(c))
	}
	if err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	ok(c, analysis)
}

func analyzePEM(fullchain string, locales ...i18n.Locale) (*certAnalysis, error) {
	current := i18n.Default
	if len(locales) > 0 {
		current = locales[0]
	}
	certs, err := parsePEMChain(fullchain)
	if err != nil {
		return nil, err
	}
	var leaf *x509.Certificate
	for _, c := range certs {
		if !c.IsCA {
			leaf = c
			break
		}
	}
	if leaf == nil {
		leaf = certs[0]
	}
	analysis := &certAnalysis{
		Subject:            leaf.Subject.String(),
		Issuer:             leaf.Issuer.String(),
		Serial:             strings.ToUpper(leaf.SerialNumber.Text(16)),
		SignatureAlgorithm: leaf.SignatureAlgorithm.String(),
		PublicKeyAlgorithm: leaf.PublicKeyAlgorithm.String(),
		NotBefore:          leaf.NotBefore,
		NotAfter:           leaf.NotAfter,
		DNSNames:           leaf.DNSNames,
		DaysLeft:           int(time.Until(leaf.NotAfter).Hours() / 24),
		ValidityDays:       int(leaf.NotAfter.Sub(leaf.NotBefore).Hours() / 24),
	}
	if analysis.DNSNames == nil {
		analysis.DNSNames = []string{}
	}
	for _, name := range leaf.DNSNames {
		if strings.HasPrefix(name, "*.") {
			analysis.IsWildcard = true
			break
		}
	}
	switch pub := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		analysis.KeyBits = pub.N.BitLen()
	case *ecdsa.PublicKey:
		analysis.KeyBits = pub.Curve.Params().BitSize
	}

	type issueDef struct {
		key     string
		params  map[string]any
		penalty int
	}
	issues := []issueDef{}
	if time.Now().After(leaf.NotAfter) {
		issues = append(issues, issueDef{key: "cert.issue.expired", penalty: 50})
	} else if analysis.DaysLeft <= 30 {
		issues = append(issues, issueDef{key: "cert.issue.expiring", params: map[string]any{"days": analysis.DaysLeft}, penalty: 15})
	}
	if leaf.Subject.String() == leaf.Issuer.String() {
		issues = append(issues, issueDef{key: "cert.issue.self_signed", penalty: 20})
	}
	if strings.Contains(leaf.SignatureAlgorithm.String(), "SHA1") {
		issues = append(issues, issueDef{key: "cert.issue.sha1", penalty: 20})
	}
	if analysis.PublicKeyAlgorithm == "RSA" && analysis.KeyBits < 2048 {
		issues = append(issues, issueDef{key: "cert.issue.rsa_small", penalty: 20})
	}
	if analysis.ValidityDays > 398 {
		issues = append(issues, issueDef{key: "cert.issue.validity", penalty: 10})
	}
	if len(leaf.DNSNames) == 0 {
		issues = append(issues, issueDef{key: "cert.issue.no_san", penalty: 10})
	}
	if len(certs) > 1 && leaf.Issuer.String() != certs[1].Subject.String() {
		issues = append(issues, issueDef{key: "cert.issue.chain", penalty: 10})
	}

	score := 100
	for _, issue := range issues {
		score -= issue.penalty
	}
	if score < 0 {
		score = 0
	}
	analysis.Score = score
	switch {
	case score >= 90:
		analysis.Level = "excellent"
	case score >= 70:
		analysis.Level = "good"
	case score >= 50:
		analysis.Level = "warning"
	default:
		analysis.Level = "danger"
	}
	analysis.Issues = make([]string, len(issues))
	for index, issue := range issues {
		analysis.Issues[index] = i18n.T(current, issue.key, issue.params)
	}

	for _, c := range certs {
		item := chainItem{
			Subject:      c.Subject.String(),
			Issuer:       c.Issuer.String(),
			IsCA:         c.IsCA,
			NotBefore:    c.NotBefore,
			NotAfter:     c.NotAfter,
			Signature:    c.SignatureAlgorithm.String(),
			SerialNumber: strings.ToUpper(c.SerialNumber.Text(16)),
		}
		switch pub := c.PublicKey.(type) {
		case *rsa.PublicKey:
			item.PublicKey = fmt.Sprintf("RSA %d", pub.N.BitLen())
		case *ecdsa.PublicKey:
			item.PublicKey = fmt.Sprintf("ECDSA %d", pub.Curve.Params().BitSize)
		default:
			item.PublicKey = c.PublicKeyAlgorithm.String()
		}
		analysis.Chain = append(analysis.Chain, item)
	}
	return analysis, nil
}

func parsePEMChain(data string) ([]*x509.Certificate, error) {
	rest := []byte(data)
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, i18n.E("api.error.parse_cert_failed", "error", err.Error())
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, i18n.E("api.error.no_valid_cert")
	}
	return certs, nil
}
