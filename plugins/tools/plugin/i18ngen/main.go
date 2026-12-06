// i18ngen 把 SDK 核心文案与官方插件文案分别合并为运行时语言文件：
//
//   - plugins/sdk/i18n/core/<locale>.json -> plugins/sdk/i18n/locales/<locale>.json
//   - plugins/main/plugins/<kind>/<id>/i18n.json -> plugins/main/i18n/locales/<locale>.json
//
// i18n.json 沿用旧的 provider 结构（顶层为 locale -> key -> value），文件
// 与 plugin.json 放在同一个插件目录。没有 i18n.json 的插件会被跳过；一旦
// 提供 i18n.json，就必须存在 ID 匹配的 plugin.json（deploy 允许 legacy ID）。
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	coreDir      = "plugins/sdk/i18n/core"
	pluginsDir   = "plugins/main/plugins"
	sdkOutDir    = "plugins/sdk/i18n/locales"
	pluginOutDir = "plugins/main/i18n/locales"
)

// pluginFile 只解析 i18ngen 做 ID 交叉校验所需的字段。
type pluginFile struct {
	Value  string `json:"value"`
	Legacy []struct {
		Value string `json:"value"`
	} `json:"legacy"`
}

type pluginI18n struct {
	kind    string
	id      string
	path    string
	locales map[string]map[string]string
}

func main() {
	providers := readPluginI18n()
	locales := readLocales(providers)

	coreCatalogs := map[string]map[string]string{}
	providerCatalogs := map[string]map[string]string{}
	for _, locale := range locales {
		coreCatalogs[locale] = map[string]string{}
		providerCatalogs[locale] = map[string]string{}
	}

	mergeDir(coreDir, locales, coreCatalogs)
	mergeProviders(providers, providerCatalogs)

	for _, locale := range locales {
		corePath := filepath.Join(sdkOutDir, locale+".json")
		writeJSON(corePath, coreCatalogs[locale])
		fmt.Printf("i18n: %s -> %d keys\n", corePath, len(coreCatalogs[locale]))

		pluginPath := filepath.Join(pluginOutDir, locale+".json")
		writeJSON(pluginPath, providerCatalogs[locale])
		fmt.Printf("i18n: %s -> %d keys\n", pluginPath, len(providerCatalogs[locale]))
	}
}

// readPluginI18n 读取 dns/deploy 插件目录下的 i18n.json，并校验它对应的
// plugin.json 存在且 ID 一致。
func readPluginI18n() []pluginI18n {
	var out []pluginI18n
	for _, kind := range []string{"dns", "deploy"} {
		out = append(out, readI18nDir(filepath.Join(pluginsDir, kind), kind)...)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].kind != out[j].kind {
			return out[i].kind < out[j].kind
		}
		return out[i].id < out[j].id
	})
	return out
}

func readI18nDir(root, kind string) []pluginI18n {
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil
	}
	check(err)

	var out []pluginI18n
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		id := entry.Name()
		dir := filepath.Join(root, id)
		path := filepath.Join(dir, "i18n.json")
		raw, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		check(err)

		pluginPath := filepath.Join(dir, "plugin.json")
		pluginRaw, err := os.ReadFile(pluginPath)
		if os.IsNotExist(err) {
			fail(fmt.Sprintf("%s: 存在 i18n.json 但没有对应的 plugin.json", path))
		}
		check(err)
		var plugin pluginFile
		if err := json.Unmarshal(pluginRaw, &plugin); err != nil {
			fail(fmt.Sprintf("%s: %v", pluginPath, err))
		}
		if !matchesPluginID(kind, id, plugin) {
			fail(fmt.Sprintf("%s: i18n.json 的 ID %q 与 plugin.json 的 ID 不一致", path, id))
		}

		var locales map[string]map[string]string
		if err := json.Unmarshal(raw, &locales); err != nil {
			fail(fmt.Sprintf("%s: %v", path, err))
		}
		out = append(out, pluginI18n{
			kind:    kind,
			id:      id,
			path:    path,
			locales: locales,
		})
	}
	return out
}

// matchesPluginID 要求 i18n 所在目录 ID 等于 plugin.json 的规范 ID；
// deploy 插件还可以匹配其 legacy 列表中的旧 ID。deploy 的目录名是 Lua
// 运行时 ID（例如 baidu），而 catalog provider 可能是 baidu_cdn，因此
// deploy 只要求同目录 plugin.json 存在且 provider ID 合法。
func matchesPluginID(kind, id string, plugin pluginFile) bool {
	if plugin.Value == id {
		return true
	}
	if kind == "deploy" {
		for _, legacy := range plugin.Legacy {
			if legacy.Value == id {
				return true
			}
		}
		return plugin.Value != ""
	}
	return false
}

func readLocales(providers []pluginI18n) []string {
	seen := map[string]bool{}
	collectLocaleFiles(coreDir, seen)
	for _, provider := range providers {
		for locale := range provider.locales {
			if strings.TrimSpace(locale) == "" {
				fail(fmt.Sprintf("%s: 空语言 key", provider.path))
			}
			seen[locale] = true
		}
	}

	out := make([]string, 0, len(seen))
	for locale := range seen {
		out = append(out, locale)
	}
	sort.Strings(out)
	if len(out) == 0 {
		fail("plugins/sdk/i18n/core 下没有语言文件")
	}
	return out
}

// collectLocaleFiles 把目录下 <locale>.json 的文件名收集为语言。
func collectLocaleFiles(dir string, seen map[string]bool) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return
	}
	check(err)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		seen[strings.TrimSuffix(entry.Name(), ".json")] = true
	}
}

func mergeDir(dir string, locales []string, catalogs map[string]map[string]string) {
	for _, locale := range locales {
		path := filepath.Join(dir, locale+".json")
		raw, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		check(err)
		var values map[string]string
		if err := json.Unmarshal(raw, &values); err != nil {
			fail(fmt.Sprintf("%s: %v", path, err))
		}
		merge(locale, path, values, catalogs)
	}
}

func mergeProviders(providers []pluginI18n, catalogs map[string]map[string]string) {
	for _, provider := range providers {
		// 按 locale 排序，让重复 key 的错误信息稳定可复现。
		providerLocales := make([]string, 0, len(provider.locales))
		for locale := range provider.locales {
			providerLocales = append(providerLocales, locale)
		}
		sort.Strings(providerLocales)
		for _, locale := range providerLocales {
			if _, ok := catalogs[locale]; !ok {
				fail(fmt.Sprintf("%s: 未知语言 %q", provider.path, locale))
			}
			merge(locale, provider.path, provider.locales[locale], catalogs)
		}
	}
}

func merge(locale, path string, values map[string]string, catalogs map[string]map[string]string) {
	catalog, ok := catalogs[locale]
	if !ok {
		fail(fmt.Sprintf("%s: 未知语言 %q", path, locale))
	}
	for key, value := range values {
		if strings.TrimSpace(key) == "" {
			fail(fmt.Sprintf("%s: 空 key", path))
		}
		if _, exists := catalog[key]; exists {
			fail(fmt.Sprintf("%s: key %q 重复", path, key))
		}
		catalog[key] = value
	}
}

func writeJSON(path string, values map[string]string) {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	ordered := make(map[string]string, len(values))
	for _, key := range keys {
		ordered[key] = values[key]
	}
	raw, err := json.MarshalIndent(ordered, "", "  ")
	check(err)
	raw = append(raw, '\n')
	check(os.MkdirAll(filepath.Dir(path), 0o755))
	check(os.WriteFile(path, raw, 0o644))
}

func check(err error) {
	if err != nil {
		fail(err.Error())
	}
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, "i18ngen: "+message)
	os.Exit(1)
}
