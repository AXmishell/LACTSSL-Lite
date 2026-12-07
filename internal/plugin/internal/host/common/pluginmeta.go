// Package common 提供 DNS/部署/通知插件共享的扫描、校验与元数据处理。
package common

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// providerMessages 是单个 provider 的多语言名称与说明。
type providerMessages struct {
	name map[string]string
	desc map[string]string
}

// ProviderI18n 直接从插件目录读取 plugin.json 与 i18n.json，返回指定 provider
// 的多语言名称与说明。插件目录是文案的唯一来源，随插件一起分发；宿主不再
// 依赖构建期生成的聚合语言包；缺少文件或 key 时返回 nil，调用方回退到
// manifest 文案。
//
// Discover 触发频率很低，文件也很小，这里不做缓存，避免插件更新后继续
// 使用旧文案。
func ProviderI18n(scriptPath, providerID string) (map[string]string, map[string]string) {
	messages := loadProviderI18n(filepath.Dir(scriptPath))
	item, ok := messages[normalizeID(providerID)]
	if !ok {
		return nil, nil
	}
	return item.name, item.desc
}

// ProviderCatalog 读取插件目录中的 i18n.json，返回 locale -> key -> 文案。
// 官方插件的字段与选项文案随插件目录一起分发，宿主在发现插件时用它填充
// ManifestField 的 LabelI18n/PlaceholderI18n/HelpI18n 覆盖表。
// 文件缺失或损坏时返回 nil，调用方保持 manifest 原样。
func ProviderCatalog(scriptPath string) map[string]map[string]string {
	return loadCatalog(filepath.Dir(scriptPath))
}

// loadCatalog 解析插件目录中的 i18n.json（顶层 locale -> key -> 文案）。
func loadCatalog(dir string) map[string]map[string]string {
	raw, err := os.ReadFile(filepath.Join(dir, "i18n.json"))
	if err != nil {
		return nil
	}
	var catalog map[string]map[string]string
	if err := json.Unmarshal(raw, &catalog); err != nil {
		return nil
	}
	if len(catalog) == 0 {
		return nil
	}
	return catalog
}

// FieldTexts 从 catalog 中按 manifest 的字段 key 提取 label/placeholder/help
// 多语言文案。某个语言缺少对应 key 时不会写入该语言；三项都缺失时返回 nil。
func FieldTexts(catalog map[string]map[string]string, labelKey, placeholderKey, helpKey string) (label, placeholder, help map[string]string) {
	return textsFor(catalog, labelKey), textsFor(catalog, placeholderKey), textsFor(catalog, helpKey)
}

// OptionLabel 从 catalog 中按下拉选项的 key 提取多语言文案。
func OptionLabel(catalog map[string]map[string]string, labelKey string) map[string]string {
	return textsFor(catalog, labelKey)
}

// textsFor 在 catalog 中查找指定 key，返回 locale -> 文案。空 key 或空文案
// 直接忽略，避免把空串注入 manifest 覆盖默认语言。
func textsFor(catalog map[string]map[string]string, key string) map[string]string {
	key = strings.TrimSpace(key)
	if key == "" || len(catalog) == 0 {
		return nil
	}
	var out map[string]string
	for locale, values := range catalog {
		text := values[key]
		if text == "" {
			continue
		}
		if out == nil {
			out = make(map[string]string)
		}
		out[locale] = text
	}
	return out
}

// loadProviderI18n 解析插件目录中的 plugin.json 与 i18n.json。
// 返回 provider ID -> 各语言名称/说明。v2 插件不再声明 legacy 旧 ID，
// 因此这里只解析规范 ID。
func loadProviderI18n(dir string) map[string]providerMessages {
	raw, err := os.ReadFile(filepath.Join(dir, "plugin.json"))
	if err != nil {
		return nil
	}
	var plugin struct {
		Value    string `json:"value"`
		LabelKey string `json:"label_key"`
		DescKey  string `json:"desc_key"`
	}
	if err := json.Unmarshal(raw, &plugin); err != nil {
		return nil
	}

	locales := loadCatalog(dir)
	if locales == nil {
		return nil
	}

	out := make(map[string]providerMessages)
	add := func(id, labelKey, descKey string) {
		id = normalizeID(id)
		if id == "" {
			return
		}
		if _, exists := out[id]; exists {
			return
		}
		messages := providerMessages{}
		for locale, values := range locales {
			label := values[labelKey]
			desc := values[descKey]
			if label == "" && desc == "" {
				continue
			}
			if messages.name == nil {
				messages.name = map[string]string{}
				messages.desc = map[string]string{}
			}
			if label != "" {
				messages.name[locale] = label
			}
			if desc != "" {
				messages.desc[locale] = desc
			}
		}
		out[id] = messages
	}
	add(plugin.Value, plugin.LabelKey, plugin.DescKey)
	return out
}

func normalizeID(id string) string {
	return strings.ToLower(strings.TrimSpace(id))
}
