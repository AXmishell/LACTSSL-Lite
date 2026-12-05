package protocol

// DeployManifest 是部署 Lua 插件通过 `manifest` 子命令输出的协议描述。
type DeployManifest struct {
	Protocol string `json:"protocol"`
	// Capabilities 是插件脚本级能力位，例如 verify-v1。
	Capabilities []string `json:"capabilities,omitempty"`
	Name         string   `json:"name,omitempty"`
	Version      string   `json:"version,omitempty"`
	SHA256       string   `json:"sha256,omitempty"`
	// Deployers 是该插件脚本支持的部署目标列表。
	Deployers []Deployer `json:"deployers"`
}

// Deployer 描述一个由 Lua 插件提供的部署目标。
// Name 与 Description 是默认语言，*I18n 是可选的多语言覆盖表；
// 旧版宿主忽略这些字段，新版宿主按当前语言优先取覆盖值。
type Deployer struct {
	ID              string            `json:"id"`
	Name            string            `json:"name,omitempty"`
	NameI18n        map[string]string `json:"name_i18n,omitempty"`
	Description     string            `json:"description,omitempty"`
	DescriptionI18n map[string]string `json:"description_i18n,omitempty"`
	Aliases         []string          `json:"aliases,omitempty"`
	Fields          []DeployField     `json:"fields,omitempty"`
	// DeployFields 是任务流程部署节点中的参数。
	DeployFields []DeployField `json:"deploy_fields,omitempty"`
	// Capabilities 非空表示该部署目标支持 verify 子命令中的只读探测。
	Capabilities []string `json:"capabilities,omitempty"`
}

// DeployField 描述外部部署目标的配置字段。
// LabelKey/PlaceholderKey/HelpKey 由宿主从官方语言包解析为当前语言；
// 第三方插件可以直接使用 Label/Placeholder/Help 字面量。
type DeployField struct {
	Key             string            `json:"key"`
	Label           string            `json:"label"`
	LabelKey        string            `json:"label_key,omitempty"`
	LabelI18n       map[string]string `json:"label_i18n,omitempty"`
	Type            string            `json:"type"`
	Required        bool              `json:"required,omitempty"`
	Secret          bool              `json:"secret,omitempty"`
	Placeholder     string            `json:"placeholder,omitempty"`
	PlaceholderKey  string            `json:"placeholder_key,omitempty"`
	PlaceholderI18n map[string]string `json:"placeholder_i18n,omitempty"`
	Help            string            `json:"help,omitempty"`
	HelpKey         string            `json:"help_key,omitempty"`
	HelpI18n        map[string]string `json:"help_i18n,omitempty"`
	Default         string            `json:"default,omitempty"`
	Options         []DeployOption    `json:"options,omitempty"`
	ShowIf          *DeployCondition  `json:"show_if,omitempty"`
	// OptionsSource 非空表示选项由插件动态提供。新版宿主会调用
	// 插件脚本的 options 子命令读取当前可选项；旧版宿主忽略该字段并按普通
	// text/select 字段渲染。
	OptionsSource string `json:"options_source,omitempty"`
	// Multiple 表示宿主应允许选择多个值；字段值仍以逗号分隔的字符串保存。
	Multiple bool `json:"multiple,omitempty"`
}

// DeployOption 是下拉选项。
type DeployOption struct {
	Label     string            `json:"label"`
	LabelKey  string            `json:"label_key,omitempty"`
	LabelI18n map[string]string `json:"label_i18n,omitempty"`
	Value     string            `json:"value"`
}

// DeployCondition 描述字段显示条件。
// Value 兼容单值条件；Values 非空时表示满足任一值即可显示。
type DeployCondition struct {
	Key    string   `json:"key"`
	Value  string   `json:"value,omitempty"`
	Values []string `json:"values,omitempty"`
}

// DeployOptionsRequest 是 options 的 stdin 请求。
// 宿主只传入当前字段与已保存的凭据/部署参数，插件负责调用远端 API。
type DeployOptionsRequest struct {
	Action   string            `json:"action"`
	Protocol string            `json:"protocol,omitempty"`
	Provider string            `json:"provider"`
	Field    string            `json:"field"`
	Source   string            `json:"source,omitempty"`
	Query    string            `json:"query,omitempty"`
	Auth     map[string]string `json:"auth,omitempty"`
	Config   map[string]string `json:"config,omitempty"`
}

// DeployOptionsResponse 是 options 的 stdout 响应。
type DeployOptionsResponse struct {
	Options []DeployOption `json:"options"`
}

// DeployPlanRequest 是 plan 的 stdin 请求。
// plan 只读取目标系统中可部署的对象，不写入证书。
type DeployPlanRequest struct {
	Action   string            `json:"action"`
	Protocol string            `json:"protocol,omitempty"`
	Provider string            `json:"provider"`
	Auth     map[string]string `json:"auth,omitempty"`
	Config   map[string]string `json:"config,omitempty"`
	Locale   string            `json:"locale,omitempty"`
}

// DeployPlanObject 是一个可部署对象，例如宝塔网站或 1Panel 网站。
// Value 是写入部署参数字段的值；Domains 是该网站绑定的域名。
type DeployPlanObject struct {
	Value   string   `json:"value"`
	Name    string   `json:"name,omitempty"`
	Domains []string `json:"domains,omitempty"`
	// Identifiers 是对象的稳定 ID 等别名，仅用于匹配用户显式选择值。
	Identifiers []string `json:"identifiers,omitempty"`
	// Webroot 是站点根目录，供 HTTP-01 验证文件定位使用。
	Webroot string `json:"webroot,omitempty"`
}

// DeployPlanResponse 是 plan 的 stdout 响应。
type DeployPlanResponse struct {
	OK       bool               `json:"ok"`
	Message  string             `json:"message,omitempty"`
	Field    string             `json:"field"`
	Multiple bool               `json:"multiple,omitempty"`
	Objects  []DeployPlanObject `json:"objects"`
}

// DeployChallengeRequest 是 challenge 的 stdin 请求。
// present 写入 HTTP-01 验证文件，cleanup 删除该文件。
type DeployChallengeRequest struct {
	Action   string            `json:"action"` // present | cleanup
	Protocol string            `json:"protocol,omitempty"`
	Provider string            `json:"provider"`
	Domain   string            `json:"domain"`
	Site     string            `json:"site,omitempty"`
	Token    string            `json:"token"`
	KeyAuth  string            `json:"key_auth"`
	Auth     map[string]string `json:"auth,omitempty"`
	Config   map[string]string `json:"config,omitempty"`
	Locale   string            `json:"locale,omitempty"`
}

// DeployChallengeResponse 是 challenge 的 stdout 响应。
type DeployChallengeResponse struct {
	OK      bool   `json:"ok"`
	Message string `json:"message,omitempty"`
	Path    string `json:"path,omitempty"`
}

// DeployRequest 是 deploy / verify 的 stdin 请求。
type DeployRequest struct {
	Action      string            `json:"action"`
	Protocol    string            `json:"protocol,omitempty"`
	Provider    string            `json:"provider"`
	Auth        map[string]string `json:"auth,omitempty"`
	Config      map[string]string `json:"config,omitempty"`
	Certificate Certificate       `json:"certificate"`
	// Mode 仅用于 verify：read 表示只读探测。
	Mode string `json:"mode,omitempty"`
	// Locale 让插件脚本返回对应语言的检查消息。
	Locale string `json:"locale,omitempty"`
}

// Certificate 是交给插件的最小证书材料。
// 私钥只通过 stdin 传递，不写入 argv 或环境变量。
type Certificate struct {
	Domain       string   `json:"domain"`
	Domains      []string `json:"domains,omitempty"`
	Issuer       string   `json:"issuer,omitempty"`
	Serial       string   `json:"serial,omitempty"`
	NotBefore    string   `json:"not_before,omitempty"`
	NotAfter     string   `json:"not_after,omitempty"`
	CertPEM      string   `json:"cert_pem"`
	FullchainPEM string   `json:"fullchain_pem"`
	KeyPEM       string   `json:"key_pem"`
}
