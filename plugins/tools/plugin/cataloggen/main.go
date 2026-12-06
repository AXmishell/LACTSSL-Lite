// cataloggen 把 plugins/main/plugins/<kind>/<id>/plugin.json 合并为
// plugins/main/catalog/data.json，供 catalog 包通过 go:embed 使用。
//
// plugin.json 沿用旧的单 provider 结构；deploy 插件可在顶层附带 legacy
// 数组，每个元素仍是一个旧 provider。legacy 条目会被展开回 deploy 列表，
// 因此 catalog/data.json 的形状与旧流程完全一致。聚合结果按 provider ID
// 排序，保证输出稳定，不需要再维护一个共享的顺序文件。
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"lactssl/plugins/main/catalog"
)

const (
	pluginsDir = "plugins/main/plugins"
	dataPath   = "plugins/main/catalog/data.json"
	// migrationsPath 暂时保持全局文件，尚未拆分到每个插件目录。
	migrationsPath = "plugins/main/catalog/migrations.json"
)

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

type dataFile struct {
	DNS                   []catalog.Provider                 `json:"dns"`
	Deploy                []catalog.Provider                 `json:"deploy"`
	DeprecatedDeployTypes map[string]string                  `json:"deprecated_deploy_types"`
	DeployMigrations      map[string]catalog.DeployMigration `json:"deploy_migrations"`
}

// pluginFile 是插件目录里的 plugin.json：内联一个规范 provider，并可带
// deploy 旧 ID 的 legacy provider 列表。
type pluginFile struct {
	catalog.Provider
	Legacy []catalog.Provider `json:"legacy,omitempty"`
}

func main() {
	dns := readProviders("dns")
	deploy := readProviders("deploy")
	migrations := readMigrations()

	data := dataFile{
		DNS:                   sortedProviders(dns),
		Deploy:                sortedProviders(deploy),
		DeprecatedDeployTypes: migrations.DeprecatedDeployTypes,
		DeployMigrations:      migrations.DeployMigrations,
	}

	writeJSON(dataPath, data)
	fmt.Printf("catalog: %d dns, %d deploy providers\n", len(data.DNS), len(data.Deploy))
}

type migrations struct {
	DeprecatedDeployTypes map[string]string                  `json:"deprecated_deploy_types"`
	DeployMigrations      map[string]catalog.DeployMigration `json:"deploy_migrations"`
}

func readMigrations() migrations {
	raw, err := os.ReadFile(migrationsPath)
	check(err)
	var out migrations
	check(json.Unmarshal(raw, &out))
	if out.DeprecatedDeployTypes == nil {
		out.DeprecatedDeployTypes = map[string]string{}
	}
	if out.DeployMigrations == nil {
		out.DeployMigrations = map[string]catalog.DeployMigration{}
	}
	return out
}

func readProviders(kind string) map[string]catalog.Provider {
	out := map[string]catalog.Provider{}
	readProviderDir(filepath.Join(pluginsDir, kind), kind, out)
	return out
}

// readProviderDir 读取一个 provider 根目录下的 <id>/plugin.json。
func readProviderDir(root, kind string, out map[string]catalog.Provider) {
	entries, err := os.ReadDir(root)
	check(err)

	for _, entry := range entries {
		if !entry.IsDir() {
			fail(fmt.Sprintf("%s: 不是插件目录", filepath.Join(root, entry.Name())))
		}
		id := entry.Name()
		dir := filepath.Join(root, id)
		if !idPattern.MatchString(id) {
			fail(fmt.Sprintf("%s: 插件目录 ID 非法: %q", dir, id))
		}

		path := filepath.Join(dir, "plugin.json")
		raw, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			// DNS 插件正在补齐元数据时可能暂时没有 plugin.json；deploy 必须
			// 提供，否则 catalog 会缺少部署目标。
			if kind == "deploy" {
				fail(fmt.Sprintf("%s: deploy 插件缺少 plugin.json", dir))
			}
			fmt.Fprintf(os.Stderr, "cataloggen: 跳过 %s（缺少 plugin.json）\n", dir)
			continue
		}
		check(err)

		var file pluginFile
		if err := json.Unmarshal(raw, &file); err != nil {
			fail(fmt.Sprintf("%s: %v", path, err))
		}
		provider := file.Provider
		// deploy 的目录名是 Lua 运行时 ID（例如 baidu），而 catalog provider
		// 的 value 可能是历史部署 ID（baidu_cdn）；两者允许不同。DNS 插件
		// 的目录名则必须与 provider ID 一致。
		if kind != "deploy" && provider.Value != id {
			fail(fmt.Sprintf("%s: provider value %q 与目录名 %q 不一致", path, provider.Value, id))
		}
		if err := validateProvider(kind, path, provider); err != nil {
			fail(err.Error())
		}
		if _, exists := out[provider.Value]; exists {
			fail(fmt.Sprintf("%s: provider %q 重复", path, provider.Value))
		}
		out[provider.Value] = provider

		if kind != "deploy" && len(file.Legacy) > 0 {
			fail(fmt.Sprintf("%s: 只有 deploy 插件支持 legacy 数组", path))
		}
		for _, legacy := range file.Legacy {
			if legacy.Value == provider.Value {
				fail(fmt.Sprintf("%s: legacy ID %q 与规范 ID 相同", path, legacy.Value))
			}
			if err := validateProvider(kind, path, legacy); err != nil {
				fail(err.Error())
			}
			if _, exists := out[legacy.Value]; exists {
				fail(fmt.Sprintf("%s: provider %q 重复（legacy）", path, legacy.Value))
			}
			out[legacy.Value] = legacy
		}
	}
}

func validateProvider(kind, path string, p catalog.Provider) error {
	if !idPattern.MatchString(p.Value) {
		return fmt.Errorf("%s: provider ID 非法: %q", path, p.Value)
	}
	if strings.TrimSpace(p.Label) == "" && strings.TrimSpace(p.LabelKey) == "" {
		return fmt.Errorf("%s: provider %q 缺少 label/label_key", path, p.Value)
	}
	for _, field := range append(append([]catalog.Field{}, p.Fields...), p.DeployFields...) {
		if strings.TrimSpace(field.Key) == "" {
			return fmt.Errorf("%s: provider %q 有空字段 key", path, p.Value)
		}
		if strings.TrimSpace(field.Label) == "" && strings.TrimSpace(field.LabelKey) == "" {
			return fmt.Errorf("%s: provider %q 字段 %q 缺少 label/label_key", path, p.Value, field.Key)
		}
	}
	return nil
}

func sortedProviders(providers map[string]catalog.Provider) []catalog.Provider {
	ids := make([]string, 0, len(providers))
	for id := range providers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]catalog.Provider, 0, len(ids))
	for _, id := range ids {
		out = append(out, providers[id])
	}
	return out
}

func writeJSON(path string, value any) {
	raw, err := json.MarshalIndent(value, "", "  ")
	check(err)
	raw = append(raw, '\n')
	check(os.WriteFile(path, raw, 0o644))
}

func check(err error) {
	if err != nil {
		fail(err.Error())
	}
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, "cataloggen: "+message)
	os.Exit(1)
}
