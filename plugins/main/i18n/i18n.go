// Package i18n 提供官方插件（provider）的多语言文案。
//
// provider 文案属于插件主体，因此从 SDK 移到本包；SDK 的 plugins/sdk/i18n
// 只保留核心文案（API、服务、通用字段等）。查找时先查本包的 provider 文案，
// 再按默认语言查找，最后回退到 SDK 的核心文案。
package i18n

import (
	"embed"
	"encoding/json"
	"strings"
	"sync"

	sdk "lactssl/pluginsdk/i18n"
)

// Locale 是 BCP 47 语言标签，与 SDK 保持一致。
type Locale = sdk.Locale

// Default 是默认语言，也是翻译缺失时的回退语言。
const Default = sdk.Default

//go:embed locales/*.json
var localeFS embed.FS

var (
	loadOnce sync.Once
	catalogs map[Locale]map[string]string
)

func load() {
	loadOnce.Do(func() {
		catalogs = map[Locale]map[string]string{}
		entries, err := localeFS.ReadDir("locales")
		if err != nil {
			return
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			raw, err := localeFS.ReadFile("locales/" + entry.Name())
			if err != nil {
				continue
			}
			var values map[string]string
			if err := json.Unmarshal(raw, &values); err != nil {
				// 单个语言文件损坏时跳过，不影响其他语言。
				continue
			}
			locale := Locale(strings.TrimSuffix(entry.Name(), ".json"))
			catalogs[locale] = values
		}
	})
}

// T 翻译指定 key。先查 provider 文案，再回退到 SDK 核心文案。
// params 使用 {name} 占位符替换。
func T(locale Locale, key string, params map[string]any) string {
	load()
	if text := lookup(locale, key); text != "" {
		return sdk.Format(text, params)
	}
	if text := lookup(Default, key); text != "" {
		return sdk.Format(text, params)
	}
	return sdk.T(locale, key, params)
}

func lookup(locale Locale, key string) string {
	values, ok := catalogs[locale]
	if !ok {
		return ""
	}
	return values[key]
}
