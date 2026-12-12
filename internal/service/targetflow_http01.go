package service

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	acmeclient "lactssl/internal/acme/client"
	"lactssl/internal/i18n"
	"lactssl/internal/model"
	pluginapi "lactssl/internal/plugin"
	"lactssl/internal/store"
)

const http01ProbeTimeout = 5 * time.Second

// http01Presenter 把 ACME HTTP-01 验证文件写入目标站点。
// 所有域名到站点的映射在构造阶段完成，Present 只做确定的写入。
type http01Presenter struct {
	keep   bool
	probe  bool
	task   *model.Task
	target map[string]http01Target // 归一化域名 -> 目标站点

	// store 与 locale 用于写任务日志和传递插件语言；不参与映射决策。
	store  *store.Store
	locale i18n.Locale
}

// http01Target 是一个域名对应的站点、部署账号与合并后的部署参数。
type http01Target struct {
	site    model.TargetSite
	account *model.DeployAccount
	config  map[string]string
}

// newHTTP01Challenge 按证书组建立域名到站点的严格映射。
// 任何歧义、缺失或通配符域名都会在签发前直接失败（fail-closed）。
func (m *Manager) newHTTP01Challenge(task *model.Task, group model.CertGroup, cfg model.TargetFlowConfig, locale i18n.Locale) (*http01Presenter, error) {
	if task == nil {
		return nil, i18n.E("task.error.not_found")
	}
	if len(group.Domains) == 0 {
		return nil, i18n.E("task.error.domains_empty")
	}
	targets := make(map[string]http01Target, len(group.Domains))
	for _, rawDomain := range group.Domains {
		domain := normalizeTargetHost(rawDomain)
		if domain == "" {
			return nil, i18n.E("task.error.domain_invalid", "domain", rawDomain)
		}
		if strings.HasPrefix(domain, "*.") {
			// HTTP-01 无法验证泛域名。
			return nil, i18n.E("task.error.http01_wildcard_unsupported", "domain", rawDomain)
		}
		site, err := resolveHTTP01Site(domain, group.Sites)
		if err != nil {
			return nil, err
		}
		if _, exists := targets[domain]; exists {
			continue
		}
		account, err := m.Store.GetDeployAccount(site.AccountID)
		if err != nil || account == nil {
			return nil, i18n.E("task.error.http01_source_unsupported", "name", siteLabel(*site))
		}
		target, err := buildHTTP01Target(*site, account, cfg.Sources)
		if err != nil {
			return nil, err
		}
		targets[domain] = target
	}
	return &http01Presenter{
		// 默认在签发完成后删除验证文件；只有显式 keep_challenge 才保留。
		keep:   cfg.HTTP01.KeepChallenge,
		probe:  cfg.HTTP01.ProbeBeforeSubmit,
		task:   task,
		target: targets,
		store:  m.Store,
		locale: locale,
	}, nil
}

// resolveHTTP01Site 在证书组内按“精确域名，其次站点值/名称”的唯一命中规则
// 查找站点。多个命中或没有命中都返回错误，避免把验证文件写到错误站点。
func resolveHTTP01Site(domain string, sites []model.TargetSite) (*model.TargetSite, error) {
	exact := make([]*model.TargetSite, 0, 1)
	for i := range sites {
		for _, candidate := range sites[i].Domains {
			if normalizeTargetHost(candidate) == domain {
				exact = append(exact, &sites[i])
				break
			}
		}
	}
	switch len(exact) {
	case 1:
		return exact[0], nil
	case 0:
	default:
		return nil, i18n.E("task.error.http01_site_ambiguous", "domain", domain)
	}

	fallback := make([]*model.TargetSite, 0, 1)
	seen := make(map[string]bool)
	for i := range sites {
		if normalizeTargetHost(sites[i].Value) != domain && normalizeTargetHost(sites[i].Name) != domain {
			continue
		}
		key := sites[i].Key
		if key == "" {
			key = sites[i].Value
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		fallback = append(fallback, &sites[i])
	}
	switch len(fallback) {
	case 1:
		return fallback[0], nil
	case 0:
		return nil, i18n.E("task.error.http01_site_unmapped", "domain", domain)
	default:
		return nil, i18n.E("task.error.http01_site_ambiguous", "domain", domain)
	}
}

// buildHTTP01Target 合并账号配置与来源部署配置，并把站点字段固定为站点值。
func buildHTTP01Target(site model.TargetSite, account *model.DeployAccount, sources []model.TargetSource) (http01Target, error) {
	def, found := DeployTypeInfo(account.Type)
	if !found {
		return http01Target{}, i18n.E("task.error.http01_source_unsupported", "name", siteLabel(site))
	}
	var sourceConfig map[string]string
	matched := false
	for _, source := range sources {
		if source.DeployAccountID != account.ID {
			continue
		}
		sourceConfig = source.DeployConfig
		matched = true
		break
	}
	if !matched {
		return http01Target{}, i18n.E("task.error.http01_source_unsupported", "name", siteLabel(site))
	}
	merged := MergeDeployConfig(def, account.Config, sourceConfig)
	deployConfig := FilterDeployConfig(def, merged)
	deployConfig = deployModeFallback(account, deployConfig)
	object, resolved := ResolveDeployObject(def, deployConfig)
	if !resolved || object.Singleton || strings.TrimSpace(object.Field) == "" {
		return http01Target{}, i18n.E("task.error.http01_source_unsupported", "name", siteLabel(site))
	}
	deployConfig[object.Field] = site.Value
	return http01Target{site: site, account: account, config: deployConfig}, nil
}

// Present 把验证材料写入目标站点，并可选探测验证 URL 是否可达。
func (c *http01Presenter) Present(ctx context.Context, challenge acmeclient.HTTP01Challenge) error {
	domain := challenge.Domain
	target, err := c.lookup(domain)
	if err != nil {
		return err
	}
	providerID := http01ProviderID(target.account, target.config)
	result, err := pluginapi.WriteDeployChallenge(ctx, providerID, pluginapi.DeployChallengeRequest{
		Action:    "present",
		Provider:  target.account.Type,
		Domain:    domain,
		Site:      target.site.Value,
		Token:     challenge.Token,
		TokenPath: challenge.TokenPath,
		TokenType: challenge.TokenType,
		KeyAuth:   challenge.KeyAuth,
		Auth:      target.account.Config,
		Config:    target.config,
		Locale:    string(c.locale),
	})
	if err != nil {
		return i18n.Wrap("task.error.http01_challenge_failed", err, "domain", domain, "error", sanitizeErrorText(err.Error()))
	}
	if !result.OK {
		return i18n.E("task.error.http01_challenge_failed", "domain", domain, "error", sanitizeErrorText(result.Message))
	}
	if strings.TrimSpace(result.Path) != "" && c.store != nil && c.task != nil {
		c.store.AddExecutionLogKey("task", c.task.ID, "info", "log.task.http01_file_written", map[string]any{
			"domain": domain,
			"path":   strings.TrimSpace(result.Path),
			"site":   target.site.Value,
		})
	}
	if c.probe {
		c.probeChallenge(ctx, challenge)
	}
	return nil
}

// CleanUp 在保留验证文件时直接返回，否则删除本次写入的验证文件。
func (c *http01Presenter) CleanUp(ctx context.Context, challenge acmeclient.HTTP01Challenge) error {
	if c.keep {
		return nil
	}
	domain := challenge.Domain
	target, err := c.lookup(domain)
	if err != nil {
		return err
	}
	result, err := pluginapi.WriteDeployChallenge(ctx, http01ProviderID(target.account, target.config), pluginapi.DeployChallengeRequest{
		Action:    "cleanup",
		Provider:  target.account.Type,
		Domain:    domain,
		Site:      target.site.Value,
		Token:     challenge.Token,
		TokenPath: challenge.TokenPath,
		TokenType: challenge.TokenType,
		KeyAuth:   challenge.KeyAuth,
		Auth:      target.account.Config,
		Config:    target.config,
		Locale:    string(c.locale),
	})
	if err != nil {
		return i18n.Wrap("task.error.http01_challenge_failed", err, "domain", domain, "error", sanitizeErrorText(err.Error()))
	}
	if !result.OK {
		return i18n.E("task.error.http01_challenge_failed", "domain", domain, "error", sanitizeErrorText(result.Message))
	}
	if c.store != nil && c.task != nil {
		path := strings.TrimSpace(result.Path)
		if path == "" {
			// 插件未返回绝对路径时用可读的相对位置兜底，避免日志出现未替换占位符。
			path = domain + challengePath(challenge)
		}
		c.store.AddExecutionLogKey("task", c.task.ID, "info", "log.task.http01_file_removed", map[string]any{
			"domain": domain,
			"site":   target.site.Value,
			"path":   path,
		})
	}
	return nil
}

// challengePath 返回验证文件在站点根目录下的路径。
func challengePath(challenge acmeclient.HTTP01Challenge) string {
	path := strings.TrimSpace(challenge.TokenPath)
	if path == "" {
		return "/.well-known/acme-challenge/" + challenge.Token
	}
	path = strings.TrimLeft(strings.ReplaceAll(path, "\\", "/"), "/")
	if strings.HasPrefix(path, "well-known/") {
		path = "." + path
	}
	return "/" + path
}

func (c *http01Presenter) lookup(domain string) (http01Target, error) {
	normalized := normalizeTargetHost(domain)
	if normalized == "" {
		return http01Target{}, i18n.E("task.error.domain_invalid", "domain", domain)
	}
	target, ok := c.target[normalized]
	if !ok {
		return http01Target{}, i18n.E("task.error.http01_site_unmapped", "domain", domain)
	}
	return target, nil
}

// probeChallenge 提交前探测验证 URL，仅告警不阻断签发。
func (c *http01Presenter) probeChallenge(ctx context.Context, challenge acmeclient.HTTP01Challenge) {
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, http01ProbeTimeout)
	defer cancel()
	scheme := "http"
	if strings.EqualFold(strings.TrimSpace(challenge.TokenType), "HTTPS") {
		scheme = "https"
	}
	url := scheme + "://" + strings.TrimSuffix(challenge.Domain, ".") + challengePath(challenge)
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, url, nil)
	if err != nil {
		c.logProbeFailure(challenge.Domain, err.Error())
		return
	}
	client := &http.Client{Timeout: http01ProbeTimeout}
	resp, err := client.Do(req)
	if err != nil {
		c.logProbeFailure(challenge.Domain, err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		c.logProbeFailure(challenge.Domain, resp.Status)
	}
}

// logProbeFailure 记录提交前探测失败。该事件不在固定 i18n key 集合内，
// 复用目标流程警告日志并携带明确文本，避免任务日志出现未翻译的 key。
func (c *http01Presenter) logProbeFailure(domain, detail string) {
	if c.store == nil || c.task == nil {
		return
	}
	c.store.AddExecutionLogKey("task", c.task.ID, "warning", "log.task.target_flow_warning", map[string]any{
		"message": fmt.Sprintf("HTTP-01 probe for %s failed: %s", domain, sanitizeErrorText(detail)),
	})
}

// http01ProviderID 选择实际部署插件 ID，兼容旧版 Lua 插件按部署对象注册的 ID。
func http01ProviderID(account *model.DeployAccount, cfg map[string]string) string {
	if account == nil {
		return ""
	}
	id := account.Type
	if key, value, ok := deployTargetModeForAccount(*account); ok && !deployTargetSupports(account.Type, key, value) {
		if legacy := legacyDeployerID(account.Type, cfg); legacy != "" {
			id = legacy
		}
	}
	if !pluginapi.HasDeployer(id) {
		if legacy := legacyDeployerID(account.Type, cfg); legacy != "" {
			id = legacy
		}
	}
	return id
}

// previewHTTP01Preflight 对 HTTP-01 预览做非破坏性检查：
// 通配符直接失败，重复域名与缺失 Webroot 只产生警告。
func previewHTTP01Preflight(groups []model.CertGroup, sites []model.TargetSite, locale i18n.Locale) ([]string, error) {
	warnings := make([]string, 0)
	for _, group := range groups {
		for _, domain := range group.Domains {
			if strings.HasPrefix(normalizeTargetHost(domain), "*.") {
				return nil, i18n.E("task.error.http01_wildcard_unsupported", "domain", domain)
			}
		}
	}
	warnedSites := make(map[string]bool)
	for _, group := range groups {
		for _, site := range group.Sites {
			key := site.Key
			if key == "" {
				key = siteLabel(site)
			}
			if warnedSites[key] {
				continue
			}
			warnedSites[key] = true
			if strings.TrimSpace(site.Webroot) == "" {
				label := siteLabel(site)
				message := i18n.T(locale, "task.target_flow.warn_http01_webroot_missing", map[string]any{"site": label})
				if message == "task.target_flow.warn_http01_webroot_missing" {
					// 缺少对应翻译时给出可读文本，避免把 key 直接展示给用户。
					message = fmt.Sprintf("site %s has no webroot; the HTTP-01 file path will be resolved by the deploy plugin", label)
				}
				warnings = append(warnings, message)
			}
		}
	}
	owners := make(map[string]string)
	warnedDomains := make(map[string]bool)
	for _, site := range sites {
		if !site.Selected || len(site.Domains) == 0 {
			continue
		}
		for _, raw := range site.Domains {
			domain := normalizeTargetHost(raw)
			if domain == "" {
				continue
			}
			owner, exists := owners[domain]
			if !exists {
				owners[domain] = site.Key
				continue
			}
			if owner == site.Key || warnedDomains[domain] {
				continue
			}
			warnedDomains[domain] = true
			warnings = append(warnings, i18n.T(locale, "task.target_flow.warn_domain_duplicate", map[string]any{"domain": domain}))
		}
	}
	return warnings, nil
}
