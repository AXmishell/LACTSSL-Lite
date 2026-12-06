package protocol

import (
	"encoding/json"

	contract "lactssl/pluginsdk/contract"
)

// DeployManifest 是部署 Lua 插件通过 `manifest` 子命令输出的协议描述。
type DeployManifest struct {
	Protocol string `json:"protocol,omitempty"`
	// Capabilities 是插件脚本级能力位，例如 verify-v1。
	Capabilities []string `json:"capabilities,omitempty"`
	// Schema 非空时表示清单使用 v2 能力契约。
	Schema string `json:"schema,omitempty"`
	// Kind 是插件类别；v2 清单必填。
	Kind string `json:"kind,omitempty"`
	// ID 是插件包标识；v2 清单必填。
	ID string `json:"id,omitempty"`
	// Runtime 是插件运行时；v2 清单必填。
	Runtime string `json:"runtime,omitempty"`
	// Interfaces 是 v2 能力声明。
	Interfaces []contract.InterfaceRef `json:"interfaces,omitempty"`
	// Permissions 是 v2 权限声明。
	Permissions []contract.Permission `json:"permissions,omitempty"`
	// Metadata 是 v2 的 kind 专属元数据，包含部署目标列表。
	Metadata json.RawMessage `json:"metadata,omitempty"`
	Name     string          `json:"name,omitempty"`
	Version  string          `json:"version,omitempty"`
	SHA256   string          `json:"sha256,omitempty"`
	// Deployers 是该插件脚本支持的部署目标列表。
	Deployers []Deployer `json:"deployers,omitempty"`
}

// ToContract 把清单转换为运行时无关的 v2 契约对象。
func (m DeployManifest) ToContract() contract.Manifest {
	kind := contract.Kind(m.Kind)
	if kind == "" {
		kind = contract.KindDeploy
	}
	return contract.Manifest{
		Schema:      m.Schema,
		Kind:        kind,
		ID:          m.ID,
		Name:        m.Name,
		Version:     m.Version,
		Runtime:     m.Runtime,
		Interfaces:  m.Interfaces,
		Permissions: m.Permissions,
		Metadata:    m.Metadata,
	}
}

// NormalizeV2 在 v2 清单上执行契约校验，并把 metadata.deployers 展开到
// Deployers 字段。
func (m *DeployManifest) NormalizeV2() error {
	if !contract.IsV2(m.Schema) {
		return nil
	}
	manifest := m.ToContract()
	if err := manifest.ValidateForKind(contract.KindDeploy); err != nil {
		return err
	}
	if err := manifest.Negotiate(contract.DefaultHostSupport()); err != nil {
		return err
	}
	var metadata struct {
		Deployers []Deployer `json:"deployers"`
	}
	if err := manifest.DecodeMetadata(&metadata); err != nil {
		return err
	}
	if len(metadata.Deployers) == 0 {
		return contract.Errorf(contract.CodeInvalidManifest, "插件元数据未声明任何部署目标")
	}
	m.Deployers = metadata.Deployers
	return nil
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
	// ObjectRules 声明该部署目标的“部署对象”字段语义。plan 只返回运行时
	// 对象清单，字段含义以这里的声明为准；旧插件可以省略该字段，由宿主
	// 使用兼容逻辑识别。
	ObjectRules []DeployObjectRule `json:"object_rules,omitempty"`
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

// DeployObjectRule 声明部署目标中“部署对象”的字段语义。
//
//   - Field 非空：plan 返回的对象值写入该部署字段。
//   - Multiple：字段允许逗号分隔的多个值。
//   - Fallback：字段留空时回退到证书域名。
//   - Singleton：目标自身是唯一对象（例如面板证书），与 Field 互斥。
//   - Kind：对象类型，仅支持 site / domain / bucket / panel。
//   - ShowIf：合并目标按模式选择不同规则，复用字段显示条件语义。
type DeployObjectRule struct {
	Field     string           `json:"field,omitempty"`
	Multiple  bool             `json:"multiple,omitempty"`
	Fallback  bool             `json:"fallback,omitempty"`
	Singleton bool             `json:"singleton,omitempty"`
	Kind      string           `json:"kind,omitempty"`
	ShowIf    *DeployCondition `json:"show_if,omitempty"`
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
	Action   string `json:"action"` // present | cleanup
	Protocol string `json:"protocol,omitempty"`
	Provider string `json:"provider"`
	Domain   string `json:"domain"`
	Site     string `json:"site,omitempty"`
	Token    string `json:"token"`
	// TokenPath 是零信 ZoTrus 等 CA 指定的验证文件路径，例如
	// .well-known/pki-validation/W725.txt；标准 ACME 为空。
	TokenPath string `json:"token_path,omitempty"`
	// TokenType 是零信扩展验证协议：HTTP 或 HTTPS。
	TokenType string            `json:"token_type,omitempty"`
	KeyAuth   string            `json:"key_auth"`
	Auth      map[string]string `json:"auth,omitempty"`
	Config    map[string]string `json:"config,omitempty"`
	Locale    string            `json:"locale,omitempty"`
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
	// SM2 是零信 SM2 双证书包（签名证书 + 加密证书）。
	SM2 *SM2Certificate `json:"sm2,omitempty"`
}

// SM2Certificate 是零信 SM2 三证书中的签名与加密证书材料。
type SM2Certificate struct {
	SignCertPEM      string `json:"sign_cert_pem"`
	SignKeyPEM       string `json:"sign_key_pem"`
	SignFullchainPEM string `json:"sign_fullchain_pem"`
	EncCertPEM       string `json:"enc_cert_pem"`
	EncKeyPEM        string `json:"enc_key_pem"`
	EncFullchainPEM  string `json:"enc_fullchain_pem"`
}
