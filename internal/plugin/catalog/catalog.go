// Package catalog 保存官方 DNS / 部署插件的静态元数据。
//
// 数据源自历史官方插件定义，字段结构需与 internal/plugin/internal/host 的
// 插件协议保持兼容。官方实现已迁移到 Lua 插件，本包仅作为元数据源供
// 插件构建工具与元数据校验使用，不参与运行时；因此放在 façade 的公开子包，
// 而不是 internal/plugin/internal，避免主程序嵌入 data.json。
package catalog

import (
	_ "embed"
	"encoding/json"
	"strings"
)

//go:embed data.json
var raw []byte

// Option 是下拉选项。
type Option struct {
	Label    string `json:"label,omitempty"`
	LabelKey string `json:"label_key,omitempty"`
	Value    string `json:"value"`
}

// Condition 描述字段显示条件。
// Value 兼容单值条件；Values 非空时表示满足任一值即可显示。
type Condition struct {
	Key    string   `json:"key"`
	Value  string   `json:"value,omitempty"`
	Values []string `json:"values,omitempty"`
}

// Field 描述服务商或部署目标的配置字段。
type Field struct {
	Key            string `json:"key"`
	Label          string `json:"label,omitempty"`
	LabelKey       string `json:"label_key,omitempty"`
	Type           string `json:"type,omitempty"`
	Required       bool   `json:"required,omitempty"`
	Secret         bool   `json:"secret,omitempty"`
	Placeholder    string `json:"placeholder,omitempty"`
	PlaceholderKey string `json:"placeholder_key,omitempty"`
	Help           string `json:"help,omitempty"`
	HelpKey        string `json:"help_key,omitempty"`
	Default        string `json:"default,omitempty"`
	// Env 是字段对应的 lego 环境变量名，仅 DNS 服务商使用。
	Env     string     `json:"env,omitempty"`
	Options []Option   `json:"options,omitempty"`
	ShowIf  *Condition `json:"show_if,omitempty"`
	// OptionsSource 非空表示选项由插件动态提供，例如 baota_sites。
	OptionsSource string `json:"options_source,omitempty"`
	// Multiple 表示字段值允许包含多个选项。
	Multiple bool `json:"multiple,omitempty"`
}

// ObjectRule 是部署对象字段语义，与插件协议 object_rules 保持一致。
type ObjectRule struct {
	Field     string     `json:"field,omitempty"`
	Multiple  bool       `json:"multiple,omitempty"`
	Fallback  bool       `json:"fallback,omitempty"`
	Singleton bool       `json:"singleton,omitempty"`
	Kind      string     `json:"kind,omitempty"`
	ShowIf    *Condition `json:"show_if,omitempty"`
}

// Provider 描述一个 DNS 服务商或部署目标。
type Provider struct {
	Value        string       `json:"value"`
	Label        string       `json:"label,omitempty"`
	LabelKey     string       `json:"label_key,omitempty"`
	Desc         string       `json:"desc,omitempty"`
	DescKey      string       `json:"desc_key,omitempty"`
	Fields       []Field      `json:"fields,omitempty"`
	DeployFields []Field      `json:"deploy_fields,omitempty"`
	ObjectRules  []ObjectRule `json:"object_rules,omitempty"`
}

type data struct {
	DNS    []Provider `json:"dns"`
	Deploy []Provider `json:"deploy"`
}

var loaded data

func init() {
	if err := json.Unmarshal(raw, &loaded); err != nil {
		panic("解析插件元数据失败: " + err.Error())
	}
}

// DNSProviders 返回全部官方 DNS 服务商元数据，按 provider ID 排序。
func DNSProviders() []Provider {
	out := make([]Provider, len(loaded.DNS))
	for i, item := range loaded.DNS {
		out[i] = cloneProvider(item)
	}
	return out
}

// Deployers 返回全部官方部署目标元数据，按 provider ID 排序。
func Deployers() []Provider {
	out := make([]Provider, len(loaded.Deploy))
	for i, item := range loaded.Deploy {
		out[i] = cloneProvider(item)
	}
	return out
}

// LookupDNS 按 ID 查找 DNS 服务商元数据。
func LookupDNS(id string) (Provider, bool) {
	return lookup(loaded.DNS, id)
}

// LookupDeployer 按 ID 查找部署目标元数据。
func LookupDeployer(id string) (Provider, bool) {
	return lookup(loaded.Deploy, id)
}

func lookup(list []Provider, id string) (Provider, bool) {
	id = normalize(id)
	for _, item := range list {
		if normalize(item.Value) == id {
			return cloneProvider(item), true
		}
	}
	return Provider{}, false
}

func cloneProvider(item Provider) Provider {
	item.Fields = cloneFields(item.Fields)
	item.DeployFields = cloneFields(item.DeployFields)
	item.ObjectRules = cloneObjectRules(item.ObjectRules)
	return item
}

func cloneObjectRules(rules []ObjectRule) []ObjectRule {
	if rules == nil {
		return nil
	}
	out := make([]ObjectRule, len(rules))
	for i, rule := range rules {
		out[i] = rule
		if rule.ShowIf != nil {
			condition := *rule.ShowIf
			if rule.ShowIf.Values != nil {
				condition.Values = append([]string(nil), rule.ShowIf.Values...)
			}
			out[i].ShowIf = &condition
		}
	}
	return out
}

func cloneFields(fields []Field) []Field {
	if fields == nil {
		return nil
	}
	out := make([]Field, len(fields))
	for i, field := range fields {
		out[i] = field
		if field.Options != nil {
			options := make([]Option, len(field.Options))
			copy(options, field.Options)
			out[i].Options = options
		}
		if field.ShowIf != nil {
			condition := *field.ShowIf
			if field.ShowIf.Values != nil {
				condition.Values = append([]string(nil), field.ShowIf.Values...)
			}
			out[i].ShowIf = &condition
		}
	}
	return out
}

func normalize(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

// EnvForProvider 把 DNS 服务商表单字段转换为 lego 环境变量。
func EnvForProvider(def Provider, cfg map[string]string) map[string]string {
	envs := make(map[string]string, len(def.Fields))
	for _, field := range def.Fields {
		if field.Env == "" {
			continue
		}
		envs[field.Env] = cfg[field.Key]
	}

	// DNSPod 的 lego 环境变量要求 ID,Token 合并形式。
	if def.Value == "dnspod" {
		id := strings.TrimSpace(cfg["api_id"])
		token := strings.TrimSpace(cfg["api_token"])
		switch {
		case id != "" && token != "":
			envs["DNSPOD_API_KEY"] = id + "," + token
		case id == "" && token == "":
			if key := strings.TrimSpace(cfg["api_key"]); key != "" {
				envs["DNSPOD_API_KEY"] = key
			}
		}
	}

	// Cloudflare 的 API Token 与 Global API Key 是两套互斥凭据。
	if def.Value == "cloudflare" {
		if strings.TrimSpace(cfg["api_token"]) != "" {
			delete(envs, "CLOUDFLARE_EMAIL")
			delete(envs, "CLOUDFLARE_API_KEY")
		} else {
			delete(envs, "CLOUDFLARE_DNS_API_TOKEN")
		}
	}
	return envs
}
