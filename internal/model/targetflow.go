package model

import "time"

// 任务流程模式。standard 是原有的「先申请、再部署」流程；
// target_beta 会先读取目标站点，再按证书分配策略申请与部署。
// target_http01 在目标流程基础上使用 HTTP-01 校验，直接把验证文件写入目标站点。
const (
	FlowStandard     = "standard"
	FlowTargetBeta   = "target_beta"
	FlowTargetHTTP01 = "target_http01"
)

// IsTargetFlow 判断流程模式是否为目标流程（standard 以外均为目标流程）。
func IsTargetFlow(mode string) bool {
	switch mode {
	case FlowTargetBeta, FlowTargetHTTP01:
		return true
	default:
		return false
	}
}

// 目标流程 Beta 的证书分配策略。
const (
	StrategySmart         = "smart"
	StrategyPerSite       = "per_site"
	StrategyPerBaseDomain = "per_base_domain"
	StrategySingle        = "single"
	StrategyPerSource     = "per_source"
	StrategyWildcard      = "wildcard"
	StrategyCustom        = "custom"
)

// 站点在预览结果中的状态。
const (
	SiteStatusReady     = "ready"
	SiteStatusCovered   = "covered"
	SiteStatusDuplicate = "duplicate"
	SiteStatusInvalid   = "invalid"
	SiteStatusSkipped   = "skipped"
)

// 站点选取模式。all 会动态纳入新增站点，selected 只保留用户显式选中的稳定键。
const (
	SelectionAll      = "all"
	SelectionSelected = "selected"
	SelectionSmart    = "smart"
)

// TargetFlowConfig 是目标流程 Beta 的持久化配置。
// 只保存部署参数，不保存任何目标凭据密钥。
type TargetFlowConfig struct {
	Sources   []TargetSource `json:"sources,omitempty"`
	Selection SiteSelection  `json:"selection"`
	Policy    CertPolicy     `json:"policy"`
	// SiteDomains 按站点手动补充域名，键是 TargetSite.Key（accountID|identifier）。
	// 手动域名合并到读取结果，用于站点本身没有绑定域名的场景。
	SiteDomains map[string][]string `json:"site_domains,omitempty"`
	// Overrides 用于「自定义分组」：每个分组显式列出站点稳定键。
	Overrides []CertGroupOverride `json:"group_overrides,omitempty"`
	// Challenge 是校验方式：dns01 | http01。
	Challenge string `json:"challenge,omitempty"`
	// HTTP01 保存 HTTP-01 校验的附加选项。
	HTTP01 HTTP01Config `json:"http01,omitempty"`
	// LastResult 只保留最近一次执行的摘要，供任务列表展示。
	LastResult *TargetFlowResult `json:"last_result,omitempty"`
}

// HTTP01Config 是 target_http01 流程的校验选项。
// 验证文件默认在签发完成后删除；KeepChallenge 仅用于需要人工排查的临时场景。
type HTTP01Config struct {
	KeepChallenge     bool `json:"keep_challenge,omitempty"`
	RetentionDays     int  `json:"retention_days,omitempty"`
	ProbeBeforeSubmit bool `json:"probe_before_submit,omitempty"`
}

// TargetSource 描述一个用于读取站点的部署目标。
type TargetSource struct {
	DeployAccountID int64             `json:"deploy_account_id"`
	DeployConfig    map[string]string `json:"deploy_config,omitempty"`
}

// SiteSelection 描述站点选取规则。
type SiteSelection struct {
	// all | selected | smart
	Mode           string   `json:"mode"`
	Keys           []string `json:"keys,omitempty"`
	IncludeDomains []string `json:"include_domains,omitempty"`
	ExcludeDomains []string `json:"exclude_domains,omitempty"`
}

// CertPolicy 描述证书分配策略。
type CertPolicy struct {
	// smart | per_site | per_base_domain | single | per_source | custom
	Strategy          string              `json:"strategy"`
	MaxDomainsPerCert int                 `json:"max_domains_per_cert,omitempty"`
	ExtraDomains      map[string][]string `json:"extra_domains,omitempty"`
}

// CertGroupOverride 是自定义分组中的一个证书组。
type CertGroupOverride struct {
	Key     string   `json:"key"`
	Label   string   `json:"label,omitempty"`
	Domains []string `json:"domains,omitempty"`
	Sites   []string `json:"sites,omitempty"`
}

// TargetFlowResult 是最近一次目标流程执行的摘要。
type TargetFlowResult struct {
	DiscoveredAt  time.Time `json:"discovered_at"`
	SiteCount     int       `json:"site_count"`
	GroupCount    int       `json:"group_count"`
	CertCount     int       `json:"cert_count"`
	DeployedCount int       `json:"deployed_count"`
	FailedCount   int       `json:"failed_count"`
	Warnings      []string  `json:"warnings,omitempty"`
}

// TargetFlowSummary 是任务列表使用的轻量摘要。
type TargetFlowSummary struct {
	SiteCount  int `json:"site_count"`
	GroupCount int `json:"group_count"`
	CertCount  int `json:"cert_count"`
}

// TargetSite 是目标系统中读取到的一个可部署站点。
type TargetSite struct {
	// Key 是跨次发现的稳定键：accountID|identifier，缺省时退回 accountID|value。
	Key         string   `json:"key"`
	AccountID   int64    `json:"account_id"`
	AccountName string   `json:"account_name,omitempty"`
	AccountType string   `json:"account_type,omitempty"`
	Value       string   `json:"value"`
	Name        string   `json:"name,omitempty"`
	Domains     []string `json:"domains"`
	// ExcludedDomains 是因公共 CA 限制被排除、不参与证书申请的域名（如 IP）。
	// 仅用于界面展示，不会进入证书组。
	ExcludedDomains []string `json:"excluded_domains,omitempty"`
	Selected        bool     `json:"selected"`
	Status          string   `json:"status"`
	Warnings        []string `json:"warnings,omitempty"`
	SiteField       string   `json:"site_field,omitempty"`
	MultipleValues  bool     `json:"multiple_values,omitempty"`
	// Kind 是部署对象类型（site/domain/bucket/panel），用于文案与判断。
	Kind string `json:"kind,omitempty"`
	// Webroot 是站点根目录，HTTP-01 校验文件会写入其 .well-known/acme-challenge。
	Webroot string `json:"webroot,omitempty"`
}

// CertGroup 是一张待申请/待复用证书及其关联站点。
type CertGroup struct {
	Key         string       `json:"key"`
	Label       string       `json:"label"`
	Domains     []string     `json:"domains"`
	Sites       []TargetSite `json:"sites"`
	Warnings    []string     `json:"warnings,omitempty"`
	ReuseCertID int64        `json:"reuse_cert_id,omitempty"`
}

// StrategyRecommendation 是智能策略推荐结果。
type StrategyRecommendation struct {
	Strategy string   `json:"strategy"`
	Reasons  []string `json:"reasons,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// TargetFlowPreview 是预览接口返回的站点与证书分组。
type TargetFlowPreview struct {
	DiscoveredAt   time.Time              `json:"discovered_at"`
	Sites          []TargetSite           `json:"sites"`
	Groups         []CertGroup            `json:"groups"`
	Recommendation StrategyRecommendation `json:"recommendation"`
	Warnings       []string               `json:"warnings,omitempty"`
	Summary        TargetFlowSummary      `json:"summary"`
}
