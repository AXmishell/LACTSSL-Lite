// i18ncheck 校验宿主、插件 SDK 与官方插件三套聚合语言文件的一致性：
//
//   - internal/i18n/locales、plugins/sdk/i18n/locales、plugins/main/i18n/locales
//   - 官方插件源文件位于 plugins/main/plugins/<kind>/<id>/i18n.json，
//     由 i18ngen 合并到 plugins/main/i18n/locales；本工具只检查聚合结果
//   - 同一 catalog 内各 locale 的 key 集合必须与 zh-CN 完全一致
//   - 每个 key 的 {placeholder} 集合必须与同 catalog 的 zh-CN 值一致
//   - 同一 locale 在 internal 与 sdk 中重复的 key 必须具有完全相同的值
//
// 只依赖标准库，可从仓库根目录执行 go run ./plugins/tools/plugin/i18ncheck。
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	internalDir = "internal/i18n/locales"
	sdkDir      = "plugins/sdk/i18n/locales"
	pluginDir   = "plugins/main/i18n/locales"
	baseLocale  = "zh-CN"
)

// placeholderRe 匹配 i18n 文案中的 {name} 占位符。
var placeholderRe = regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)

type catalog struct {
	name    string
	dir     string
	locales map[string]map[string]string
	paths   map[string]string
}

type checker struct {
	errs []string
}

func main() {
	c := &checker{}

	catalogs := []*catalog{
		c.loadCatalog("internal", internalDir),
		c.loadCatalog("sdk", sdkDir),
		c.loadCatalog("main", pluginDir),
	}

	for _, cat := range catalogs {
		c.checkKeySets(cat)
		c.checkPlaceholders(cat)
	}
	c.checkSharedValues(catalogs[0], catalogs[1])

	if len(c.errs) > 0 {
		sort.Strings(c.errs)
		for _, msg := range c.errs {
			fmt.Fprintln(os.Stderr, msg)
		}
		fmt.Fprintf(os.Stderr, "i18n check: %d error(s)\n", len(c.errs))
		os.Exit(1)
	}
	fmt.Println("i18n check: ok")
}

func (c *checker) addf(format string, args ...any) {
	c.errs = append(c.errs, fmt.Sprintf(format, args...))
}

// loadCatalog 读取目录下的全部 <locale>.json；单个文件失败不会中断其余检查。
func (c *checker) loadCatalog(name, dir string) *catalog {
	cat := &catalog{
		name:    name,
		dir:     dir,
		locales: map[string]map[string]string{},
		paths:   map[string]string{},
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		c.addf("%s: 无法读取语言目录: %v", dir, err)
		return cat
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		locale := strings.TrimSuffix(entry.Name(), ".json")
		path := filepath.Join(dir, entry.Name())
		values, ok := c.loadFile(path)
		if !ok {
			continue
		}
		cat.locales[locale] = values
		cat.paths[locale] = path
	}
	return cat
}

func (c *checker) loadFile(path string) (map[string]string, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		c.addf("%s: 无法读取: %v", path, err)
		return nil, false
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		c.addf("%s: JSON 无效: %v", path, err)
		return nil, false
	}

	values := make(map[string]string, len(fields))
	for key, field := range fields {
		if strings.TrimSpace(key) == "" {
			c.addf("%s: 存在空 key", path)
			continue
		}
		var value string
		if err := json.Unmarshal(field, &value); err != nil {
			c.addf("%s: key %q: 值必须是字符串", path, key)
			continue
		}
		if strings.TrimSpace(value) == "" {
			c.addf("%s: key %q: 值为空或仅包含空白字符", path, key)
			continue
		}
		values[key] = value
	}
	return values, true
}

// checkKeySets 要求同 catalog 内每个 locale 的 key 集合与 zh-CN 完全一致。
func (c *checker) checkKeySets(cat *catalog) {
	base, ok := cat.locales[baseLocale]
	if !ok {
		c.addf("%s: 缺少基准 locale %s", cat.dir, baseLocale)
		return
	}
	basePath := cat.paths[baseLocale]

	locales := make([]string, 0, len(cat.locales))
	for locale := range cat.locales {
		locales = append(locales, locale)
	}
	sort.Strings(locales)

	for _, locale := range locales {
		if locale == baseLocale {
			continue
		}
		path := cat.paths[locale]
		values := cat.locales[locale]
		for key := range base {
			if _, exists := values[key]; !exists {
				c.addf("%s: locale %q: 缺少 key %q（基准 %s）", path, locale, key, basePath)
			}
		}
		for key := range values {
			if _, exists := base[key]; !exists {
				c.addf("%s: locale %q: 多出 key %q（基准 %s）", path, locale, key, basePath)
			}
		}
	}
}

// checkPlaceholders 要求同 catalog 内每个 key 的占位符集合与 zh-CN 一致。
func (c *checker) checkPlaceholders(cat *catalog) {
	base, ok := cat.locales[baseLocale]
	if !ok {
		return
	}

	locales := make([]string, 0, len(cat.locales))
	for locale := range cat.locales {
		locales = append(locales, locale)
	}
	sort.Strings(locales)

	for _, locale := range locales {
		if locale == baseLocale {
			continue
		}
		path := cat.paths[locale]
		for key, value := range cat.locales[locale] {
			baseValue, exists := base[key]
			if !exists {
				continue // key 集合差异已由 checkKeySets 报告
			}
			want := placeholders(baseValue)
			got := placeholders(value)
			if !equalSets(want, got) {
				c.addf("%s: locale %q: key %q: 占位符 %s 与 %s 的 %s 不一致",
					path, locale, key, formatSet(got), baseLocale, formatSet(want))
			}
		}
	}
}

// checkSharedValues 要求 internal 与 sdk 中同一 locale 的共享 key 值完全相同。
func (c *checker) checkSharedValues(internal, sdk *catalog) {
	for locale, internalValues := range internal.locales {
		sdkValues, ok := sdk.locales[locale]
		if !ok {
			continue
		}
		internalPath := internal.paths[locale]
		sdkPath := sdk.paths[locale]
		keys := make([]string, 0, len(internalValues))
		for key := range internalValues {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			sdkValue, exists := sdkValues[key]
			if !exists {
				continue
			}
			if internalValues[key] != sdkValue {
				c.addf("%s: locale %q: key %q 与 %s 的值不一致: %q != %q",
					internalPath, locale, key, sdkPath, internalValues[key], sdkValue)
			}
		}
	}
}

func placeholders(value string) map[string]bool {
	out := map[string]bool{}
	for _, match := range placeholderRe.FindAllStringSubmatch(value, -1) {
		out[match[1]] = true
	}
	return out
}

func equalSets(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for name := range a {
		if !b[name] {
			return false
		}
	}
	return true
}

func formatSet(set map[string]bool) string {
	names := make([]string, 0, len(set))
	for name := range set {
		names = append(names, "{"+name+"}")
	}
	sort.Strings(names)
	if len(names) == 0 {
		return "{}"
	}
	return "[" + strings.Join(names, " ") + "]"
}
