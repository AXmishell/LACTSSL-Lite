// i18ngen 把 SDK 核心文案与官方插件文案分别合并为运行时语言文件：
//
//   - plugins/sdk/i18n/core/<locale>.json -> plugins/sdk/i18n/locales/<locale>.json
//   - plugins/main/i18n/providers/<kind>/<id>.json -> plugins/main/i18n/locales/<locale>.json
//
// provider 输入每个 provider 一个文件，文件内含各 locale。两个包分别通过 go:embed
// 使用各自目录。新增 provider 时只改自己的 i18n 文件，避免多人同时修改 70 KB 的
// 语言文件。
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
	providersDir = "plugins/main/i18n/providers"
	sdkOutDir    = "plugins/sdk/i18n/locales"
	pluginOutDir = "plugins/main/i18n/locales"
)

func main() {
	locales := readLocales()
	coreCatalogs := map[string]map[string]string{}
	providerCatalogs := map[string]map[string]string{}
	for _, locale := range locales {
		coreCatalogs[locale] = map[string]string{}
		providerCatalogs[locale] = map[string]string{}
	}

	mergeDir(coreDir, locales, coreCatalogs)
	mergeProviders(providerCatalogs)

	for _, locale := range locales {
		corePath := filepath.Join(sdkOutDir, locale+".json")
		writeJSON(corePath, coreCatalogs[locale])
		fmt.Printf("i18n: %s -> %d keys\n", corePath, len(coreCatalogs[locale]))

		pluginPath := filepath.Join(pluginOutDir, locale+".json")
		writeJSON(pluginPath, providerCatalogs[locale])
		fmt.Printf("i18n: %s -> %d keys\n", pluginPath, len(providerCatalogs[locale]))
	}
}

func readLocales() []string {
	seen := map[string]bool{}
	collectLocaleFiles(coreDir, seen)
	for _, kind := range []string{"dns", "deploy"} {
		collectProviderLocales(filepath.Join(providersDir, kind), seen)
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

// collectProviderLocales 读取 provider 文件外层的 locale key，补充语言集合。
func collectProviderLocales(dir string, seen map[string]bool) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return
	}
	check(err)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		raw, err := os.ReadFile(path)
		check(err)
		var values map[string]json.RawMessage
		if err := json.Unmarshal(raw, &values); err != nil {
			fail(fmt.Sprintf("%s: %v", path, err))
		}
		for locale := range values {
			seen[locale] = true
		}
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

func mergeProviders(catalogs map[string]map[string]string) {
	for _, kind := range []string{"dns", "deploy"} {
		root := filepath.Join(providersDir, kind)
		entries, err := os.ReadDir(root)
		if os.IsNotExist(err) {
			continue
		}
		check(err)
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			id := strings.TrimSuffix(entry.Name(), ".json")
			if _, err := os.Stat(filepath.Join("plugins/main/catalog", kind, id+".json")); err != nil {
				fail(fmt.Sprintf("%s/%s/%s.json 没有对应的 plugins/main/catalog/%s/%s.json", providersDir, kind, id, kind, id))
			}
			path := filepath.Join(root, entry.Name())
			raw, err := os.ReadFile(path)
			check(err)
			var provider map[string]map[string]string
			if err := json.Unmarshal(raw, &provider); err != nil {
				fail(fmt.Sprintf("%s: %v", path, err))
			}
			locales := make([]string, 0, len(provider))
			for locale := range provider {
				locales = append(locales, locale)
			}
			sort.Strings(locales)
			for _, locale := range locales {
				merge(locale, path, provider[locale], catalogs)
			}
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
