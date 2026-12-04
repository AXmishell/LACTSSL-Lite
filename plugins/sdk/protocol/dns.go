package protocol

// DNSManifest 是 DNS Lua 插件通过 `manifest` 子命令输出的协议描述。
type DNSManifest struct {
	// Protocol 目前固定为 v1。
	Protocol string `json:"protocol"`
	// Capabilities 是插件脚本级能力位，例如 verify-v1。
	Capabilities []string `json:"capabilities,omitempty"`
	// Name 是插件脚本的可读名称，仅用于日志与展示。
	Name string `json:"name,omitempty"`
	// Version 是插件脚本版本号，仅用于展示。
	Version string `json:"version,omitempty"`
	// SHA256 是插件脚本内容的 sha256；非空时主程序会校验。
	SHA256 string `json:"sha256,omitempty"`
	// Providers 是该插件脚本支持的服务商列表。
	Providers []DNSProvider `json:"providers"`
}

// DNSProvider 描述一个由 Lua 插件提供的 DNS 服务商。
// Name/Description 是默认语言，*I18n 是可选的多语言覆盖表；旧版宿主忽略。
type DNSProvider struct {
	ID              string            `json:"id"`
	Name            string            `json:"name,omitempty"`
	NameI18n        map[string]string `json:"name_i18n,omitempty"`
	Description     string            `json:"description,omitempty"`
	DescriptionI18n map[string]string `json:"description_i18n,omitempty"`
	Aliases         []string          `json:"aliases,omitempty"`
	Fields          []DNSField        `json:"fields,omitempty"`
	// Capabilities 非空表示该服务商支持 verify 子命令中的只读探测。
	Capabilities []string `json:"capabilities,omitempty"`
}

// DNSField 描述外部服务商的配置字段，与内置 FieldDef 的 JSON 结构保持兼容。
// LabelKey/PlaceholderKey/HelpKey 由宿主从官方语言包解析为当前语言；
// 第三方插件可以直接使用 Label/Placeholder/Help 字面量。
type DNSField struct {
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
	Options         []DNSOption       `json:"options,omitempty"`
	ShowIf          *DNSCondition     `json:"show_if,omitempty"`
}

// DNSOption 是下拉选项。
type DNSOption struct {
	Label     string            `json:"label"`
	LabelKey  string            `json:"label_key,omitempty"`
	LabelI18n map[string]string `json:"label_i18n,omitempty"`
	Value     string            `json:"value"`
}

// DNSCondition 描述字段显示条件。
type DNSCondition struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// DNSRequest 是 present / cleanup / verify 的 stdin 请求。
type DNSRequest struct {
	Action   string            `json:"action"`
	Provider string            `json:"provider"`
	Config   map[string]string `json:"config,omitempty"`
	Domain   string            `json:"domain,omitempty"`
	Token    string            `json:"token,omitempty"`
	KeyAuth  string            `json:"key_auth,omitempty"`
	// RecordName 是 ZoTrus 风格 challenge 的完整记录名；非空时插件应写入该记录。
	RecordName string `json:"record_name,omitempty"`
	// RecordValue 是待写入的记录值。
	RecordValue string `json:"record_value,omitempty"`
	// RecordType 是记录类型（例如 TXT 或 CNAME）；为空时按 TXT 处理。
	RecordType string `json:"record_type,omitempty"`
	// RecordZone 是记录所属的 DNS zone；为空时由插件自行推导。
	RecordZone string `json:"record_zone,omitempty"`
	// RecordRelativeName 是记录在 zone 内的相对名称。
	RecordRelativeName string `json:"record_relative_name,omitempty"`
	// RecordTTL 是记录的生存时间（秒）；0 表示使用服务商默认值。
	RecordTTL int `json:"record_ttl,omitempty"`
	// Mode 仅用于 verify：read 表示只读探测。
	Mode string `json:"mode,omitempty"`
	// Locale 让插件脚本返回对应语言的检查消息。
	Locale string `json:"locale,omitempty"`
}
