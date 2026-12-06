// metadatacheck 校验新的一插件一目录布局：
//
//   - plugins/main/plugins/<kind>/<id>/<id>.lua
//   - plugins/main/plugins/<kind>/<id>/plugin.json
//   - plugins/main/plugins/<kind>/<id>/i18n.json
//   - plugins/main/plugins/<kind>/<id>/icon.*
//
// 同时检查 deploy legacy 与 catalog/migrations.json 的映射，以及
// plugins/main/plugins.json 中 deploy/notify/DNS provider 清单的一致性。
// plugins/main/legacy 单独报告，不当作插件目录处理。
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	pluginapi "lactssl/internal/plugin"
	"lactssl/plugins/main/catalog"
)

const (
	pluginsRoot = "plugins/main/plugins"
	legacyRoot  = "plugins/main/legacy"

	pluginsManifestPath = "plugins/main/plugins.json"
	migrationsPath      = "plugins/main/catalog/migrations.json"
)

var (
	idPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	localePattern = regexp.MustCompile(`^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$`)
	iconPattern   = regexp.MustCompile(`^icon\.(svg|png|webp)$`)
)

type manifest struct {
	Plugins []struct {
		Kind      string   `json:"kind"`
		ID        string   `json:"id"`
		Providers []string `json:"providers"`
	} `json:"plugins"`
}

type migrations struct {
	DeprecatedDeployTypes map[string]string                  `json:"deprecated_deploy_types"`
	DeployMigrations      map[string]catalog.DeployMigration `json:"deploy_migrations"`
}

// pluginFile 是插件目录里的 plugin.json：内联一个规范 provider，并可带
// deploy 旧 ID 的 legacy provider 列表。
type pluginFile struct {
	catalog.Provider
	Legacy []catalog.Provider `json:"legacy,omitempty"`
}

type kindScan struct {
	kind string
	// canonical 是目录名对应的规范 provider ID。
	canonical map[string]bool
	// legacy 是 deploy 旧 ID -> 所在插件的规范 ID。
	legacy map[string]string
}

type checker struct {
	root string
	errs []string
}

func main() {
	c := &checker{root: "."}
	c.run()
	if len(c.errs) > 0 {
		sort.Strings(c.errs)
		for _, msg := range c.errs {
			fmt.Fprintln(os.Stderr, msg)
		}
		fmt.Fprintf(os.Stderr, "metadata check: %d error(s)\n", len(c.errs))
		os.Exit(1)
	}
	fmt.Println("metadata check: ok")
}

func (c *checker) addf(format string, args ...any) {
	c.errs = append(c.errs, fmt.Sprintf(format, args...))
}

func (c *checker) run() {
	m, manifestOK := c.readManifest()
	mig, migrationsOK := c.readMigrations()

	scans := map[string]*kindScan{}
	for _, kind := range []string{"dns", "deploy", "notify"} {
		scans[kind] = c.scanKind(kind)
	}

	if migrationsOK {
		c.checkLegacyMigrations(mig, scans["deploy"])
	}
	if manifestOK {
		c.checkManifest(m, scans)
	}
	c.reportLegacy(scans["dns"])
}

func (c *checker) readManifest() (manifest, bool) {
	var m manifest
	path := filepath.Join(c.root, pluginsManifestPath)
	raw, err := os.ReadFile(path)
	if err != nil {
		c.addf("%s: 无法读取: %v", path, err)
		return m, false
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		c.addf("%s: JSON 无效: %v", path, err)
		return m, false
	}
	return m, true
}

func (c *checker) readMigrations() (migrations, bool) {
	var mig migrations
	path := filepath.Join(c.root, migrationsPath)
	raw, err := os.ReadFile(path)
	if err != nil {
		c.addf("%s: 无法读取: %v", path, err)
		return mig, false
	}
	if err := json.Unmarshal(raw, &mig); err != nil {
		c.addf("%s: JSON 无效: %v", path, err)
		return mig, false
	}
	if mig.DeprecatedDeployTypes == nil {
		mig.DeprecatedDeployTypes = map[string]string{}
	}
	if mig.DeployMigrations == nil {
		mig.DeployMigrations = map[string]catalog.DeployMigration{}
	}
	return mig, true
}

func (c *checker) scanKind(kind string) *kindScan {
	scan := &kindScan{
		kind:      kind,
		canonical: map[string]bool{},
		legacy:    map[string]string{},
	}
	root := filepath.Join(c.root, pluginsRoot, kind)
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		c.addf("%s: 缺少插件类型目录", filepath.Join(pluginsRoot, kind))
		return scan
	}
	if err != nil {
		c.addf("%s: 无法读取: %v", root, err)
		return scan
	}
	for _, entry := range entries {
		dir := filepath.Join(pluginsRoot, kind, entry.Name())
		if !entry.IsDir() {
			c.addf("%s: 不是插件目录", dir)
			continue
		}
		c.scanPluginDir(kind, entry.Name(), filepath.Join(root, entry.Name()), scan)
	}
	return scan
}

func (c *checker) scanPluginDir(kind, id, dir string, scan *kindScan) {
	relDir := filepath.Join(pluginsRoot, kind, id)
	if !idPattern.MatchString(id) {
		c.addf("%s: 插件目录 ID 非法: %q", relDir, id)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		c.addf("%s: 无法读取: %v", relDir, err)
		return
	}

	var luaFiles []string
	var iconFiles []string
	var plugin *pluginFile
	var i18n map[string]map[string]string
	hasPluginJSON := false
	hasI18nJSON := false

	pluginPath := filepath.Join(dir, "plugin.json")
	i18nPath := filepath.Join(dir, "i18n.json")
	relPluginPath := filepath.Join(relDir, "plugin.json")
	relI18nPath := filepath.Join(relDir, "i18n.json")

	for _, entry := range entries {
		name := entry.Name()
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if err != nil {
			c.addf("%s: 无法读取: %v", path, err)
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if strings.HasSuffix(name, ".lua") || name == "plugin.json" || name == "i18n.json" || strings.HasPrefix(name, "icon.") {
				c.addf("%s: 不允许符号链接", filepath.Join(relDir, name))
			}
			continue
		}
		if info.IsDir() {
			continue
		}

		switch {
		case strings.HasSuffix(name, ".lua"):
			if !info.Mode().IsRegular() {
				c.addf("%s: Lua 文件必须是普通文件", filepath.Join(relDir, name))
				continue
			}
			luaFiles = append(luaFiles, name)
		case name == "plugin.json":
			hasPluginJSON = true
			if !info.Mode().IsRegular() {
				c.addf("%s: plugin.json 必须是普通文件", filepath.Join(relDir, name))
				continue
			}
			plugin = c.readPluginJSON(relDir, pluginPath)
		case name == "i18n.json":
			hasI18nJSON = true
			if !info.Mode().IsRegular() {
				c.addf("%s: i18n.json 必须是普通文件", filepath.Join(relDir, name))
				continue
			}
			i18n = c.readI18nJSON(relDir, i18nPath)
		case strings.HasPrefix(name, "icon."):
			if !info.Mode().IsRegular() {
				c.addf("%s: 图标必须是普通文件", filepath.Join(relDir, name))
				continue
			}
			iconFiles = append(iconFiles, name)
		}
	}

	switch {
	case len(luaFiles) == 0:
		if hasPluginJSON || hasI18nJSON {
			c.addf("%s: 存在元数据文件但缺少 Lua 插件文件", relDir)
		} else {
			c.addf("%s: 缺少 Lua 插件文件", relDir)
		}
	case len(luaFiles) > 1:
		c.addf("%s: 包含多个 Lua 文件: %s", relDir, strings.Join(luaFiles, ", "))
	default:
		if luaFiles[0] != id+".lua" {
			c.addf("%s: Lua 文件名必须为 %s.lua（当前 %s）", relDir, id, luaFiles[0])
		}
	}

	if len(iconFiles) > 1 {
		c.addf("%s: 存在多个图标文件: %s", relDir, strings.Join(iconFiles, ", "))
	}
	for _, icon := range iconFiles {
		if !iconPattern.MatchString(icon) {
			c.addf("%s: 图标文件名必须为 icon.svg、icon.png 或 icon.webp（当前 %s）", relDir, icon)
		}
	}

	if kind == "deploy" && !hasPluginJSON {
		c.addf("%s: deploy 插件缺少 plugin.json", relDir)
	}

	if plugin != nil {
		c.validateProvider(relPluginPath, plugin.Provider)
		// deploy 的目录名是 Lua 运行时 ID（例如 baidu），plugin.json 的
		// value 则是 catalog provider ID（baidu_cdn），两者允许不同。
		if kind != "deploy" && plugin.Value != id {
			c.addf("%s: plugin.json 的 value %q 与目录名 %q 不一致", relPluginPath, plugin.Value, id)
		}
		if kind != "deploy" && len(plugin.Legacy) > 0 {
			c.addf("%s: 只有 deploy 插件支持 legacy 数组", relPluginPath)
		}

		canonicalID := plugin.Value
		if canonicalID == "" {
			canonicalID = id
		}
		if scan.canonical[canonicalID] {
			c.addf("%s: provider %q 重复", relPluginPath, canonicalID)
		}
		scan.canonical[canonicalID] = true

		localLegacy := map[string]bool{}
		for _, legacy := range plugin.Legacy {
			c.validateProvider(relPluginPath+" legacy", legacy)
			if legacy.Value == canonicalID {
				c.addf("%s: legacy ID %q 与规范 ID 相同", relPluginPath, legacy.Value)
			}
			if localLegacy[legacy.Value] {
				c.addf("%s: legacy ID %q 重复", relPluginPath, legacy.Value)
				continue
			}
			localLegacy[legacy.Value] = true
			if legacy.Value == "" {
				continue
			}
			if existing, exists := scan.legacy[legacy.Value]; exists {
				c.addf("%s: legacy ID %q 与其他插件 %q 重复", relPluginPath, legacy.Value, existing)
				continue
			}
			scan.legacy[legacy.Value] = canonicalID
		}
	}

	if hasI18nJSON {
		if !hasPluginJSON {
			c.addf("%s: 存在 i18n.json 但没有对应的 plugin.json", relI18nPath)
		} else if plugin != nil && !matchesPluginID(kind, id, *plugin) {
			c.addf("%s: i18n.json 的 ID %q 与 plugin.json 不一致", relI18nPath, id)
		}
		if i18n != nil {
			c.validateI18n(relI18nPath, i18n)
		}
	}
}

func (c *checker) readPluginJSON(relDir, path string) *pluginFile {
	raw, err := os.ReadFile(path)
	if err != nil {
		c.addf("%s: 无法读取: %v", filepath.Join(relDir, "plugin.json"), err)
		return nil
	}
	var plugin pluginFile
	if err := json.Unmarshal(raw, &plugin); err != nil {
		c.addf("%s: JSON 无效: %v", filepath.Join(relDir, "plugin.json"), err)
		return nil
	}
	return &plugin
}

func (c *checker) readI18nJSON(relDir, path string) map[string]map[string]string {
	raw, err := os.ReadFile(path)
	if err != nil {
		c.addf("%s: 无法读取: %v", filepath.Join(relDir, "i18n.json"), err)
		return nil
	}
	var locales map[string]map[string]string
	if err := json.Unmarshal(raw, &locales); err != nil {
		c.addf("%s: JSON 无效: %v", filepath.Join(relDir, "i18n.json"), err)
		return nil
	}
	return locales
}

func (c *checker) validateProvider(path string, p catalog.Provider) {
	if !idPattern.MatchString(p.Value) {
		c.addf("%s: provider ID 非法: %q", path, p.Value)
	}
	if strings.TrimSpace(p.Label) == "" && strings.TrimSpace(p.LabelKey) == "" {
		c.addf("%s: provider %q 缺少 label/label_key", path, p.Value)
	}
	for _, field := range append(append([]catalog.Field{}, p.Fields...), p.DeployFields...) {
		if strings.TrimSpace(field.Key) == "" {
			c.addf("%s: provider %q 有空字段 key", path, p.Value)
		}
		if strings.TrimSpace(field.Label) == "" && strings.TrimSpace(field.LabelKey) == "" {
			c.addf("%s: provider %q 字段 %q 缺少 label/label_key", path, p.Value, field.Key)
		}
	}
}

// validateI18n 校验语言名合法、无空值，且所有语言的 key 集合一致。
func (c *checker) validateI18n(path string, locales map[string]map[string]string) {
	if len(locales) == 0 {
		c.addf("%s: 没有语言条目", path)
		return
	}

	names := make([]string, 0, len(locales))
	for locale := range locales {
		names = append(names, locale)
	}
	sort.Strings(names)

	for _, locale := range names {
		if !localePattern.MatchString(locale) {
			c.addf("%s: 非法语言 key %q", path, locale)
		}
		values := locales[locale]
		if len(values) == 0 {
			c.addf("%s: 语言 %q 没有文案", path, locale)
		}
		for key, value := range values {
			if strings.TrimSpace(key) == "" {
				c.addf("%s: 语言 %q: 空 key", path, locale)
				continue
			}
			if strings.TrimSpace(value) == "" {
				c.addf("%s: 语言 %q: key %q 的值为空", path, locale, key)
			}
		}
	}

	base := locales[names[0]]
	for _, locale := range names[1:] {
		values := locales[locale]
		for key := range base {
			if _, ok := values[key]; !ok {
				c.addf("%s: 语言 %q: 缺少 key %q（基准 %s）", path, locale, key, names[0])
			}
		}
		for key := range values {
			if _, ok := base[key]; !ok {
				c.addf("%s: 语言 %q: 多出 key %q（基准 %s）", path, locale, key, names[0])
			}
		}
	}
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

func (c *checker) checkLegacyMigrations(mig migrations, scan *kindScan) {
	for old, target := range mig.DeprecatedDeployTypes {
		dm, ok := mig.DeployMigrations[old]
		if !ok {
			c.addf("migrations: 旧 ID %q 缺少 deploy_migrations 条目", old)
			continue
		}
		if dm.Provider != target {
			c.addf("migrations: 旧 ID %q 的 deploy_migrations.provider=%q 与 deprecated_deploy_types=%q 不一致", old, dm.Provider, target)
		}
	}
	for old := range mig.DeployMigrations {
		if _, ok := mig.DeprecatedDeployTypes[old]; !ok {
			c.addf("migrations: 旧 ID %q 缺少 deprecated_deploy_types 条目", old)
		}
	}

	for old, canonical := range scan.legacy {
		target, ok := mig.DeprecatedDeployTypes[old]
		if !ok {
			c.addf("plugin.json legacy ID %q 未在 migrations.deprecated_deploy_types 中定义", old)
		} else if canonical != target {
			c.addf("plugin.json legacy ID %q 映射到 %q，但 migrations 映射到 %q", old, canonical, target)
		}

		dm, ok := mig.DeployMigrations[old]
		if !ok {
			c.addf("plugin.json legacy ID %q 缺少 deploy_migrations 条目", old)
		} else if dm.Provider != canonical {
			c.addf("plugin.json legacy ID %q 所在插件为 %q，但 deploy_migrations.provider=%q", old, canonical, dm.Provider)
		}
	}
	for old := range mig.DeprecatedDeployTypes {
		if _, ok := scan.legacy[old]; !ok {
			c.addf("deploy 插件的 plugin.json legacy 列表缺少旧 ID %q", old)
		}
	}
}

func (c *checker) checkManifest(m manifest, scans map[string]*kindScan) {
	lists := map[string][]string{}
	for _, entry := range m.Plugins {
		if _, ok := scans[entry.Kind]; !ok {
			c.addf("plugins.json %s/%s: 未知 kind %q", entry.Kind, entry.ID, entry.Kind)
			continue
		}
		seen := map[string]bool{}
		for _, raw := range entry.Providers {
			id := strings.TrimSpace(raw)
			if id == "" {
				c.addf("plugins.json %s/%s: 包含空 provider ID", entry.Kind, entry.ID)
				continue
			}
			if seen[id] {
				c.addf("plugins.json %s/%s: provider %q 重复", entry.Kind, entry.ID, id)
				continue
			}
			seen[id] = true
			lists[entry.Kind] = append(lists[entry.Kind], id)
		}
	}

	// deploy: 清单只能包含规范 ID，且必须覆盖全部 deploy 插件目录。
	deployIDs := scans["deploy"].canonical
	listedDeploy := map[string]bool{}
	for _, id := range lists["deploy"] {
		if !deployIDs[id] {
			c.addf("plugins.json 部署清单包含未知 ID %s", id)
			continue
		}
		listedDeploy[id] = true
	}
	for id := range deployIDs {
		if !listedDeploy[id] {
			c.addf("plugins.json 部署清单缺少 %s", id)
		}
	}

	// notify: 与宿主官方通知渠道集合保持一致。
	notifyIDs := stringSet(pluginapi.OfficialNotifyChannelIDs())
	listedNotify := stringSet(lists["notify"])
	for id := range notifyIDs {
		if !listedNotify[id] {
			c.addf("plugins.json 通知清单缺少 %s", id)
		}
	}
	for id := range listedNotify {
		if !notifyIDs[id] {
			c.addf("plugins.json 通知清单包含未知 ID %s", id)
		}
	}

	// DNS: 不要求存在 bundle 条目；但一旦列出，ID 必须是已知 DNS 插件或
	// catalog 中仍保留的 DNS provider。
	knownDNS := map[string]bool{}
	for id := range scans["dns"].canonical {
		knownDNS[id] = true
	}
	for _, provider := range catalog.DNSProviders() {
		knownDNS[strings.ToLower(strings.TrimSpace(provider.Value))] = true
	}
	for _, id := range lists["dns"] {
		if !knownDNS[id] {
			c.addf("plugins.json DNS 清单包含未知 ID %s", id)
		}
	}
}

func (c *checker) reportLegacy(dnsScan *kindScan) {
	root := filepath.Join(c.root, legacyRoot)
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		c.addf("%s: 无法读取: %v", legacyRoot, err)
		return
	}
	dirs := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			c.addf("%s: 不是 legacy 类型目录", filepath.Join(legacyRoot, entry.Name()))
			continue
		}
		dirs++
		if entry.Name() == "dns" {
			c.checkLegacyDNS(filepath.Join(root, entry.Name()), dnsScan)
		}
	}
	fmt.Printf("metadata check: legacy: %d dir(s) under %s (not treated as plugin dirs)\n", dirs, legacyRoot)
}

// checkLegacyDNS 校验没有 Lua 的 catalog-only DNS 元数据。这些条目不属于
// 插件目录，但会被 cataloggen/i18ngen 合并进生成结果。
func (c *checker) checkLegacyDNS(root string, dnsScan *kindScan) {
	entries, err := os.ReadDir(root)
	if err != nil {
		c.addf("%s: 无法读取: %v", filepath.Join(legacyRoot, "dns"), err)
		return
	}
	for _, entry := range entries {
		relDir := filepath.Join(legacyRoot, "dns", entry.Name())
		if !entry.IsDir() {
			c.addf("%s: 不是 legacy 元数据目录", relDir)
			continue
		}
		id := entry.Name()
		if !idPattern.MatchString(id) {
			c.addf("%s: legacy DNS ID 非法: %q", relDir, id)
		}
		dir := filepath.Join(root, id)

		pluginPath := filepath.Join(dir, "plugin.json")
		plugin := c.readPluginJSON(relDir, pluginPath)
		if plugin != nil {
			if plugin.Value != id {
				c.addf("%s: plugin.json 的 value %q 与目录名 %q 不一致", filepath.Join(relDir, "plugin.json"), plugin.Value, id)
			}
			if len(plugin.Legacy) > 0 {
				c.addf("%s: legacy DNS 条目不支持 legacy 数组", filepath.Join(relDir, "plugin.json"))
			}
			c.validateProvider(filepath.Join(relDir, "plugin.json"), plugin.Provider)
			if dnsScan != nil && dnsScan.canonical[plugin.Value] {
				c.addf("%s: legacy DNS ID %q 与 plugins/main/plugins/dns 下的插件冲突", relDir, plugin.Value)
			}
		}

		i18nPath := filepath.Join(dir, "i18n.json")
		if _, err := os.Stat(i18nPath); err == nil {
			if plugin == nil {
				c.addf("%s: 存在 i18n.json 但没有有效的 plugin.json", filepath.Join(relDir, "i18n.json"))
			}
			if i18n := c.readI18nJSON(relDir, i18nPath); i18n != nil {
				c.validateI18n(filepath.Join(relDir, "i18n.json"), i18n)
			}
		} else if !os.IsNotExist(err) {
			c.addf("%s: 无法读取: %v", filepath.Join(relDir, "i18n.json"), err)
		}
	}
}

func stringSet(values []string) map[string]bool {
	out := make(map[string]bool, len(values))
	for _, value := range values {
		if value = strings.ToLower(strings.TrimSpace(value)); value != "" {
			out[value] = true
		}
	}
	return out
}
