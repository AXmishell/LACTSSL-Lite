package protocol

import (
	"encoding/json"

	contract "lactssl/pluginsdk/contract"
)

// NotifyManifest 是通知 Lua 插件通过 `manifest` 子命令输出的协议描述。
type NotifyManifest struct {
	Protocol string `json:"protocol,omitempty"`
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
	// Metadata 是 v2 的 kind 专属元数据，包含通知渠道列表。
	Metadata json.RawMessage `json:"metadata,omitempty"`
	Name     string          `json:"name,omitempty"`
	Version  string          `json:"version,omitempty"`
	SHA256   string          `json:"sha256,omitempty"`
	// Channels 是该插件脚本支持的通知渠道列表。
	Channels []NotifyChannel `json:"channels,omitempty"`
}

// ToContract 把清单转换为运行时无关的 v2 契约对象。
func (m NotifyManifest) ToContract() contract.Manifest {
	kind := contract.Kind(m.Kind)
	if kind == "" {
		kind = contract.KindNotify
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

// NormalizeV2 在 v2 清单上执行契约校验，并把 metadata.channels 展开到
// Channels 字段。
func (m *NotifyManifest) NormalizeV2() error {
	if !contract.IsV2(m.Schema) {
		return nil
	}
	manifest := m.ToContract()
	if err := manifest.ValidateForKind(contract.KindNotify); err != nil {
		return err
	}
	if err := manifest.Negotiate(contract.DefaultHostSupport()); err != nil {
		return err
	}
	var metadata struct {
		Channels []NotifyChannel `json:"channels"`
	}
	if err := manifest.DecodeMetadata(&metadata); err != nil {
		return err
	}
	if len(metadata.Channels) == 0 {
		return contract.Errorf(contract.CodeInvalidManifest, "插件元数据未声明任何通知渠道")
	}
	m.Channels = metadata.Channels
	return nil
}

// NotifyChannel 描述一个由 Lua 插件提供的通知渠道。
type NotifyChannel struct {
	ID          string   `json:"id"`
	Name        string   `json:"name,omitempty"`
	Description string   `json:"description,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
	// Fields 是渠道配置字段；secret 或 password 字段会被脱敏并加密保存。
	Fields []NotifyField `json:"fields,omitempty"`
}

// NotifyField 描述通知渠道的配置字段。
// LabelKey 供官方前端做本地化；第三方插件可以直接使用 Label。
type NotifyField struct {
	Key         string         `json:"key"`
	Label       string         `json:"label,omitempty"`
	LabelKey    string         `json:"label_key,omitempty"`
	Type        string         `json:"type,omitempty"`
	Required    bool           `json:"required,omitempty"`
	Secret      bool           `json:"secret,omitempty"`
	Placeholder string         `json:"placeholder,omitempty"`
	Help        string         `json:"help,omitempty"`
	Default     string         `json:"default,omitempty"`
	Options     []NotifyOption `json:"options,omitempty"`
}

// NotifyOption 是下拉选项。
type NotifyOption struct {
	Label    string `json:"label,omitempty"`
	LabelKey string `json:"label_key,omitempty"`
	Value    string `json:"value"`
}

// NotifyRequest 是 send 的 stdin 请求。
type NotifyRequest struct {
	Action   string         `json:"action"`
	Protocol string         `json:"protocol,omitempty"`
	Channel  string         `json:"channel"`
	Config   map[string]any `json:"config,omitempty"`
	Title    string         `json:"title,omitempty"`
	Body     string         `json:"body,omitempty"`
}
