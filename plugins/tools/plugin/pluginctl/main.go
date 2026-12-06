// pluginctl 是插件仓库的构建与索引工具。
//
// 用法：
//
//	go run ./plugins/tools/plugin/pluginctl manifest   # 生成 plugins/main/plugins.json（内部版本）
//	go run ./plugins/tools/plugin/pluginctl manifest -version 1.3.4  # 部署/通知等合并包统一使用 tag 版本
//	go run ./plugins/tools/plugin/pluginctl gen        # 校验合并包清单
//	go run ./plugins/tools/plugin/pluginctl matrix     # 输出 CI 矩阵 JSON
//	go run ./plugins/tools/plugin/pluginctl index -assets dist -base-url https://.../releases/download -valid-for 720h -out index.json
//	go run ./plugins/tools/plugin/pluginctl validate -in index.json
package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	pluginapi "lactssl/internal/plugin"
	"lactssl/plugins/main/catalog"
	"lactssl/plugins/main/i18n"
	"lactssl/plugins/tools/plugin/buildver"
	"lactssl/plugins/tools/plugin/indexschema"
)

const (
	manifestPath = "plugins/main/plugins.json"
	// 主/次版本由人工维护；补丁号由 manifest 根据各合并包自身的输入内容自动递增。
	// 每个包独立计数：只有自己的源码/图标等输入变化时才升版，共享目录（protocol、sdk、
	// i18n 等）的改动不再同时触发所有包升版。
	// 跟随上游模块版本的包不走这套版本计算。
	deployBaseVer = "1.0"
	notifyBaseVer = "1.0"
)

type pluginEntry struct {
	Kind          string   `json:"kind"`
	ID            string   `json:"id"`
	Version       string   `json:"version"`
	Tag           string   `json:"tag"`
	MinHost       string   `json:"min_host,omitempty"`
	Name          string   `json:"name,omitempty"`
	Description   string   `json:"description,omitempty"`
	Bundle        bool     `json:"bundle,omitempty"`
	Providers     []string `json:"providers,omitempty"`
	VariantOf     string   `json:"variant_of,omitempty"`
	ConflictsWith []string `json:"conflicts_with,omitempty"`
	HideIcon      bool     `json:"hide_icon,omitempty"`
	SDK           string   `json:"sdk,omitempty"`
	// SourceHash 是该合并包输入文件的内容指纹，用于自动递增补丁版本。
	SourceHash string `json:"source_hash,omitempty"`

	// baseVersion 是主/次版本基线，只用于 manifest 计算，不写入 plugins.json。
	baseVersion string
	// upstreamModule 非空时，版本号直接使用 go.mod 中该模块的版本（去掉 v 前缀），
	// 不参与内容指纹递增，也不会被 tag 发布版本覆盖。
	upstreamModule string
}

type manifestFile struct {
	Schema  int           `json:"schema"`
	Plugins []pluginEntry `json:"plugins"`
}

type assetMeta struct {
	Kind             string   `json:"kind"`
	SourceHash       string   `json:"source_hash,omitempty"`
	ID               string   `json:"id"`
	Version          string   `json:"version"`
	Tag              string   `json:"tag"`
	Name             string   `json:"name,omitempty"`
	Description      string   `json:"description,omitempty"`
	Bundle           bool     `json:"bundle,omitempty"`
	Providers        []string `json:"providers,omitempty"`
	VariantOf        string   `json:"variant_of,omitempty"`
	ConflictsWith    []string `json:"conflicts_with,omitempty"`
	HideIcon         bool     `json:"hide_icon,omitempty"`
	SDK              string   `json:"sdk,omitempty"`
	OS               string   `json:"os"`
	Arch             string   `json:"arch"`
	Asset            string   `json:"asset"`
	SHA256           string   `json:"sha256"`
	Size             int64    `json:"size"`
	UncompressedSize int64    `json:"uncompressed_size,omitempty"`
}

type indexFile struct {
	Schema      int           `json:"schema"`
	Channel     string        `json:"channel"`
	Protocol    string        `json:"protocol"`
	Revision    uint64        `json:"revision,omitempty"`
	GeneratedAt string        `json:"generated_at"`
	ExpiresAt   string        `json:"expires_at,omitempty"`
	Plugins     []indexPlugin `json:"plugins"`
	Icons       []indexIcon   `json:"icons,omitempty"`
}

// iconAsset 是仓库 assets/icons 下的一张图标。
type iconAsset struct {
	Kind    string
	ID      string
	Ext     string
	MIME    string
	SHA256  string
	Data    []byte
	Source  string
	Aliases []string
}

// indexIcon 是索引中的内联图标，kind/id 为规范 ID，aliases 为历史 ID。
type indexIcon struct {
	Kind    string   `json:"kind"`
	ID      string   `json:"id"`
	MIME    string   `json:"mime"`
	SHA256  string   `json:"sha256"`
	Data    string   `json:"data"`
	Aliases []string `json:"aliases,omitempty"`
}

const (
	pluginRoot   = "plugins/main/plugins"
	maxIconBytes = 64 << 10
)

var iconIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

var iconMIME = map[string]string{
	".svg":  "image/svg+xml",
	".png":  "image/png",
	".webp": "image/webp",
}

type indexPlugin struct {
	Kind             string                `json:"kind"`
	SourceHash       string                `json:"source_hash,omitempty"`
	ID               string                `json:"id"`
	Name             string                `json:"name,omitempty"`
	Description      string                `json:"description,omitempty"`
	Version          string                `json:"version"`
	Protocol         string                `json:"protocol"`
	MinHost          string                `json:"min_host,omitempty"`
	Bundle           bool                  `json:"bundle,omitempty"`
	Providers        []string              `json:"providers,omitempty"`
	VariantOf        string                `json:"variant_of,omitempty"`
	ConflictsWith    []string              `json:"conflicts_with,omitempty"`
	HideIcon         bool                  `json:"hide_icon,omitempty"`
	SDK              string                `json:"sdk,omitempty"`
	UncompressedSize int64                 `json:"uncompressed_size,omitempty"`
	Single           bool                  `json:"single,omitempty"`
	Deprecated       bool                  `json:"deprecated,omitempty"`
	Assets           map[string]indexAsset `json:"assets"`
}

type indexAsset struct {
	URL              string `json:"url"`
	SHA256           string `json:"sha256"`
	Size             int64  `json:"size"`
	UncompressedSize int64  `json:"uncompressed_size,omitempty"`
}

func main() {
	if len(os.Args) < 2 {
		fail("用法: pluginctl manifest|gen|matrix|index|validate")
	}
	switch os.Args[1] {
	case "manifest":
		cmdManifest(os.Args[2:])
	case "validate":
		cmdValidate(os.Args[2:])
	case "gen":
		cmdGen()
	case "matrix":
		cmdMatrix()
	case "index":
		cmdIndex(os.Args[2:])
	default:
		fail("未知子命令: " + os.Args[1])
	}
}

func cmdManifest(args []string) {
	fs := flag.NewFlagSet("manifest", flag.ExitOnError)
	version := fs.String("version", "", "合并包统一使用的发布版本（tag 构建；跟随上游版本的包除外）")
	fs.Parse(args)

	entries := buildEntries()

	previous := map[string]pluginEntry{}
	if old, err := readManifest(); err == nil {
		for _, entry := range old {
			previous[entry.Kind+"|"+entry.ID] = entry
		}
	} else if !os.IsNotExist(err) {
		fail(err.Error())
	}

	for i := range entries {
		hash, err := buildver.HashPaths(".", sourcePaths(entries[i]))
		if err != nil {
			fail("计算 " + entries[i].Kind + "/" + entries[i].ID + " 内容指纹失败: " + err.Error())
		}
		entries[i].SourceHash = hash
		if entries[i].upstreamModule != "" {
			v, err := moduleVersion(entries[i].upstreamModule)
			if err != nil {
				fail("读取 " + entries[i].upstreamModule + " 版本失败: " + err.Error())
			}
			entries[i].Version = v
			continue
		}
		if old, ok := previous[entries[i].Kind+"|"+entries[i].ID]; ok {
			entries[i].Version = buildver.Next(old.Version, old.SourceHash, entries[i].baseVersion, hash)
		}
	}

	if raw := strings.TrimSpace(*version); raw != "" {
		tagVersion := strings.TrimPrefix(raw, "v")
		if !versionPattern.MatchString(tagVersion) {
			fail("发布版本格式不合法: " + *version)
		}
		for i := range entries {
			// 跟随上游版本的包不使用仓库 tag 版本。
			if entries[i].upstreamModule != "" {
				continue
			}
			entries[i].Version = tagVersion
		}
	}

	for _, entry := range entries {
		if !versionPattern.MatchString(entry.Version) {
			fail("插件版本格式不合法: " + entry.Kind + "/" + entry.ID + " " + entry.Version)
		}
	}
	sortEntries(entries)
	out := manifestFile{Schema: 2, Plugins: entries}
	writeJSON(manifestPath, out)
	fmt.Printf("wrote %s with %d bundles\n", manifestPath, len(entries))
}

var versionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([.+-][0-9A-Za-z.-]+)?$`)

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
var tagPattern = regexp.MustCompile(`^[a-z0-9_]+$`)

// sourcePaths 返回影响某个合并包产物的输入。
// 公共构建输入（go.mod/go.sum、许可证、协议、SDK、i18n 运行时、
// outbound 与生成的 catalog 聚合）会编进每个插件包，因此变化时所有由内容
// 指纹管理的包都会升版；插件自身的源码仍只影响对应类型的包。
// 这样避免“版本相同但二进制内容不同”，代价是共享代码改动会触发多个包升版。
func sourcePaths(entry pluginEntry) []string {
	paths := []string{
		"go.mod",
		"go.sum",
		"plugins/tools/plugin",
		"plugins/main/LICENSE",
		"plugins/sdk/protocol",
		"plugins/sdk/outbound",
		"plugins/sdk/i18n",
		"plugins/main/i18n",
		"plugins/main/catalog",
	}
	switch entry.Kind {
	case "deploy":
		return append(paths, "internal/plugin/internal/host/deploy", "plugins/main/plugins/deploy")
	case "notify":
		return append(paths, "internal/plugin/internal/host/notify", "plugins/main/plugins/notify")
	}
	return paths
}

// buildEntries 生成合并插件包：官方 DNS/部署/通知实现已迁移到 Lua，
// 这里只保留部署与通知两个历史合并包的元数据，供插件索引与升级流程使用。
func buildEntries() []pluginEntry {
	deployIDs := make([]string, 0, 8)
	for _, p := range catalog.Deployers() {
		if p.Deprecated {
			continue
		}
		deployIDs = append(deployIDs, p.Value)
	}
	notifyIDs := pluginapi.OfficialNotifyChannelIDs()
	return []pluginEntry{
		{
			Kind: "deploy", ID: "all", Version: deployBaseVer + ".0", Tag: "bundle_deploy_all",
			Name: "部署插件包", Description: "包含全部官方证书部署目标实现。",
			Bundle: true, Providers: deployIDs, baseVersion: deployBaseVer,
		},
		{
			Kind: "notify", ID: "all", Version: notifyBaseVer + ".0", Tag: "bundle_notify_all",
			Name: "通知插件包", Description: "包含全部官方通知渠道实现。",
			Bundle: true, Providers: notifyIDs, baseVersion: notifyBaseVer,
		},
	}
}

func sortEntries(entries []pluginEntry) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Kind != entries[j].Kind {
			return entries[i].Kind < entries[j].Kind
		}
		return entries[i].ID < entries[j].ID
	})
}

func readManifest() ([]pluginEntry, error) {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, err
	}
	var m manifestFile
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("解析 plugins.json 失败: %w", err)
	}
	return m.Plugins, nil
}

func loadManifest() []pluginEntry {
	entries, err := readManifest()
	if err != nil {
		fail("读取 plugins.json 失败: " + err.Error())
	}
	return entries
}

// moduleVersion 从 go.mod 读取指定模块的版本，并去掉 semver 的 v 前缀。
// 只处理直接 require；replace / exclude 行会被忽略。
func moduleVersion(module string) (string, error) {
	raw, err := os.ReadFile("go.mod")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "//") || strings.Contains(line, "=>") {
			continue
		}
		fields := strings.Fields(line)
		switch {
		case len(fields) >= 2 && fields[0] == module && strings.HasPrefix(fields[1], "v"):
			return strings.TrimPrefix(fields[1], "v"), nil
		case len(fields) >= 3 && fields[0] == "require" && fields[1] == module && strings.HasPrefix(fields[2], "v"):
			return strings.TrimPrefix(fields[2], "v"), nil
		}
	}
	return "", fmt.Errorf("go.mod 中没有找到 %s 的版本", module)
}

func cmdMatrix() {
	entries := loadManifest()
	writeJSONTo(os.Stdout, entries)
	fmt.Println()
}

// cmdGen 保留历史子命令以兼容 make manifest。
// 官方 DNS/部署/通知实现均已迁移到 Lua，不再生成 Go 插件分组。
func cmdGen() {
	for _, entry := range loadManifest() {
		if entry.Kind == "dns" {
			fail("官方 DNS 实现已迁移到 Lua，不再支持 Go DNS 合并包: " + entry.ID)
		}
	}
	fmt.Println("no generated DNS groups (official DNS plugins are Lua scripts)")
}

// entryProviders 返回插件包覆盖的 provider 集合；单插件包没有 providers 时用自身 ID。
func entryProviders(entry pluginEntry) []string {
	if len(entry.Providers) > 0 {
		return entry.Providers
	}
	return []string{entry.ID}
}

// loadIcons 读取 plugins/main/plugins/<kind>/<id>/icon.(svg|png|webp) 下的全部图标，
// 并从 deploy 插件的 legacy 字段展开历史 ID 别名。
func loadIcons() (map[string]map[string]*iconAsset, error) {
	icons := map[string]map[string]*iconAsset{}
	for _, kind := range []string{"dns", "deploy", "notify"} {
		dir := filepath.Join(pluginRoot, kind)
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			id := entry.Name()
			if !iconIDPattern.MatchString(id) {
				return nil, fmt.Errorf("图标 ID 非法: %q", id)
			}
			asset, err := loadIconAsset(kind, id, filepath.Join(dir, id))
			if err != nil {
				return nil, err
			}
			if asset == nil {
				continue
			}
			if kind == "deploy" {
				aliases, err := deployIconAliases(id, filepath.Join(dir, id))
				if err != nil {
					return nil, err
				}
				asset.Aliases = aliases
			}
			if icons[kind] == nil {
				icons[kind] = map[string]*iconAsset{}
			}
			icons[kind][id] = asset
		}
	}
	for _, byID := range icons {
		for _, asset := range byID {
			sort.Strings(asset.Aliases)
		}
	}
	return icons, nil
}

// deployIconAliases 从 deploy 插件的 plugin.json 读取 legacy 旧 ID。旧 ID 与
// 规范 ID 共用同一张图标，不再维护单独的全局别名表。
func deployIconAliases(id, dir string) ([]string, error) {
	path := filepath.Join(dir, "plugin.json")
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var file struct {
		Legacy []struct {
			Value string `json:"value"`
		} `json:"legacy"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("解析 %s 失败: %w", path, err)
	}
	aliases := make([]string, 0, len(file.Legacy))
	seen := map[string]bool{}
	for _, legacy := range file.Legacy {
		alias := legacy.Value
		if alias == "" || alias == id || seen[alias] {
			continue
		}
		if !iconIDPattern.MatchString(alias) {
			return nil, fmt.Errorf("%s: 图标别名非法: %q", path, alias)
		}
		seen[alias] = true
		aliases = append(aliases, alias)
	}
	return aliases, nil
}

// loadIconAsset 从单个插件目录中读取可选的 icon.(svg|png|webp)。
// 目录内其他文件（.lua、plugin.json、i18n.json）会被忽略；同一目录出现
// 多个图标文件视为错误，避免发布结果不确定。
func loadIconAsset(kind, id, dir string) (*iconAsset, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var asset *iconAsset
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		ext := strings.ToLower(filepath.Ext(name))
		mime, ok := iconMIME[ext]
		if !ok || !strings.EqualFold(strings.TrimSuffix(name, filepath.Ext(name)), "icon") {
			continue
		}
		if asset != nil {
			return nil, fmt.Errorf("图标重复: %s/%s", kind, id)
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		path := filepath.Join(dir, name)
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("图标必须是普通文件: %s", path)
		}
		if info.Size() > maxIconBytes {
			return nil, fmt.Errorf("图标 %s 超过 %d 字节", path, maxIconBytes)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(data)
		asset = &iconAsset{
			Kind: kind, ID: id, Ext: ext, MIME: mime,
			SHA256: hex.EncodeToString(sum[:]), Data: data,
			Source: path,
		}
	}
	return asset, nil
}

func mustLoadIcons() map[string]map[string]*iconAsset {
	icons, err := loadIcons()
	if err != nil {
		fail(err.Error())
	}
	return icons
}

// buildIndexIcons 只为 plugins.json 中仍存在的 provider 输出图标。
func buildIndexIcons(icons map[string]map[string]*iconAsset, entries []pluginEntry) []indexIcon {
	wanted := map[string]bool{}
	for _, entry := range entries {
		for _, provider := range entryProviders(entry) {
			wanted[entry.Kind+"|"+provider] = true
		}
	}
	out := make([]indexIcon, 0)
	for kind, byID := range icons {
		for id, asset := range byID {
			if !wanted[kind+"|"+id] {
				continue
			}
			out = append(out, indexIcon{
				Kind: kind, ID: id, MIME: asset.MIME, SHA256: asset.SHA256,
				Data:    "data:" + asset.MIME + ";base64," + base64.StdEncoding.EncodeToString(asset.Data),
				Aliases: asset.Aliases,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func findEntryByID(entries []pluginEntry, kind, id string) (pluginEntry, bool) {
	for _, e := range entries {
		if e.Kind == kind && e.ID == id {
			return e, true
		}
	}
	return pluginEntry{}, false
}

func cmdIndex(args []string) {
	fs := flag.NewFlagSet("index", flag.ExitOnError)
	assets := fs.String("assets", "dist", "directory containing *.meta.json")
	baseURL := fs.String("base-url", "", "release download base URL")
	bucket := fs.String("bucket", "", "release 名前缀：URL 为 <base-url>/<bucket>-<kind>/<asset>；留空按 <kind>-<id>-v<version>")
	prev := fs.String("prev", "", "已有 index.json，用于合并未重建的插件")
	allowDowngrade := fs.Bool("allow-downgrade", false, "允许新索引版本低于旧索引（用于显式重置插件版本）")
	requireComplete := fs.Bool("require-complete", false, "要求索引覆盖 plugins.json 中的全部插件（发布使用）")
	skipSchema := fs.Bool("skip-schema", false, "跳过 JSON Schema 结构校验（仅用于紧急排障）")
	validFor := fs.Duration("valid-for", 30*24*time.Hour, "索引有效期；0 表示不写 expires_at")
	out := fs.String("out", "index.json", "output index path")
	fs.Parse(args)
	if *baseURL == "" {
		fail("index 需要 -base-url")
	}
	if *validFor < 0 {
		fail("-valid-for 不能为负数")
	}
	metas, err := filepath.Glob(filepath.Join(*assets, "*.meta.json"))
	if err != nil {
		fail(err.Error())
	}
	type group struct {
		meta   assetMeta
		assets map[string]indexAsset
	}
	groups := map[string]map[string]*group{}
	for _, path := range metas {
		raw, err := os.ReadFile(path)
		if err != nil {
			fail(err.Error())
		}
		var meta assetMeta
		if err := json.Unmarshal(raw, &meta); err != nil {
			fail(err.Error())
		}
		if meta.Kind != "dns" && meta.Kind != "deploy" && meta.Kind != "notify" {
			fail("meta kind 非法: " + meta.Kind)
		}
		if !idPattern.MatchString(meta.ID) {
			fail("meta ID 非法: " + meta.ID)
		}
		if !versionPattern.MatchString(meta.Version) {
			fail("meta 版本非法: " + meta.Version)
		}
		if meta.Asset == "" || strings.ContainsAny(meta.Asset, `/\`) || strings.Contains(meta.Asset, "..") {
			fail("meta 资产名非法: " + meta.Asset)
		}
		if !idPattern.MatchString(meta.OS) || !idPattern.MatchString(meta.Arch) {
			fail("meta 平台非法: " + meta.OS + "/" + meta.Arch)
		}
		if len(meta.SHA256) != 64 {
			fail("meta sha256 非法: " + meta.SHA256)
		}
		if _, err := hex.DecodeString(meta.SHA256); err != nil {
			fail("meta sha256 非法: " + meta.SHA256)
		}
		key := meta.Kind + "|" + meta.ID
		if groups[key] == nil {
			groups[key] = map[string]*group{}
		}
		item := groups[key][meta.Version]
		if item == nil {
			item = &group{meta: meta, assets: map[string]indexAsset{}}
			groups[key][meta.Version] = item
		}
		releaseTag := fmt.Sprintf("%s-%s-v%s", meta.Kind, meta.ID, meta.Version)
		if *bucket != "" {
			releaseTag = *bucket + "-" + meta.Kind
		}
		item.assets[meta.OS+"/"+meta.Arch] = indexAsset{
			URL:              strings.TrimRight(*baseURL, "/") + "/" + releaseTag + "/" + meta.Asset,
			SHA256:           meta.SHA256,
			Size:             meta.Size,
			UncompressedSize: meta.UncompressedSize,
		}
	}
	plugins := make([]indexPlugin, 0, len(groups))
	for _, versions := range groups {
		var latest *group
		for _, item := range versions {
			if latest == nil || compareVersion(item.meta.Version, latest.meta.Version) > 0 {
				latest = item
			}
		}
		if latest == nil {
			continue
		}
		meta := latest.meta
		name, desc := meta.Name, meta.Description
		if name == "" || desc == "" {
			if def, ok := lookupMeta(meta.Kind, meta.ID); ok {
				if name == "" {
					name = def.name
				}
				if desc == "" {
					desc = def.desc
				}
			}
		}
		hideIcon := meta.HideIcon
		if !hideIcon {
			if entry, ok := findEntryByID(loadManifest(), meta.Kind, meta.ID); ok {
				hideIcon = entry.HideIcon
			}
		}
		plugins = append(plugins, indexPlugin{
			Kind: meta.Kind, ID: meta.ID, SourceHash: meta.SourceHash, Name: name, Description: desc,
			Version: meta.Version, Protocol: "v1", Bundle: meta.Bundle,
			Providers: meta.Providers, VariantOf: meta.VariantOf, ConflictsWith: meta.ConflictsWith,
			HideIcon: hideIcon, SDK: meta.SDK, UncompressedSize: meta.UncompressedSize,
			Single: !meta.Bundle, Assets: latest.assets,
		})
	}
	prevIndex, hasPrev := loadPrevIndex(*prev)
	now := time.Now().UTC()
	index := indexFile{
		Schema: 1, Channel: "stable", Protocol: "v1",
		Revision: nextRevision(prevIndex, hasPrev), GeneratedAt: now.Format(time.RFC3339),
		Plugins: plugins,
	}
	if *validFor > 0 {
		index.ExpiresAt = now.Add(*validFor).UTC().Format(time.RFC3339)
	}
	if hasPrev {
		plugins = mergeIndex(plugins, prevIndex, *allowDowngrade)
		index.Plugins = plugins
	}
	if *requireComplete {
		expected := map[string]bool{}
		for _, entry := range loadManifest() {
			expected[entry.Kind+"|"+entry.ID] = true
		}
		seen := map[string]bool{}
		for _, plugin := range index.Plugins {
			key := plugin.Kind + "|" + plugin.ID
			if !expected[key] {
				fail("索引包含 plugins.json 中不存在的插件: " + key)
			}
			if seen[key] {
				fail("索引包含重复插件: " + key)
			}
			seen[key] = true
		}
		for key := range expected {
			if !seen[key] {
				fail("索引缺少 plugins.json 中的插件: " + key)
			}
		}
	}
	sort.Slice(index.Plugins, func(i, j int) bool {
		a, b := index.Plugins[i], index.Plugins[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.ID < b.ID
	})
	index.Icons = buildIndexIcons(mustLoadIcons(), loadManifest())
	if !*skipSchema {
		raw, err := json.Marshal(index)
		if err != nil {
			fail("编码索引失败: " + err.Error())
		}
		if err := indexschema.Validate(raw); err != nil {
			fail("索引 JSON Schema 校验失败: " + err.Error())
		}
	}
	writeJSON(*out, index)
	fmt.Printf("wrote %s with %d plugins and %d icons\n", *out, len(index.Plugins), len(index.Icons))
}

// cmdValidate 校验已有索引文件的结构契约，发布流程在发布前调用。
func cmdValidate(args []string) {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	in := fs.String("in", "index.json", "待校验的索引文件")
	fs.Parse(args)
	raw, err := os.ReadFile(*in)
	if err != nil {
		fail("读取索引失败: " + err.Error())
	}
	if err := indexschema.Validate(raw); err != nil {
		fail("索引 JSON Schema 校验失败: " + err.Error())
	}
	fmt.Printf("%s: index schema valid\n", *in)
}

// loadPrevIndex 读取上一份索引。文件不存在表示首次发布，不视为错误。
func loadPrevIndex(path string) (indexFile, bool) {
	path = strings.TrimSpace(path)
	if path == "" {
		return indexFile{}, false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return indexFile{}, false
		}
		fail("读取旧索引失败: " + err.Error())
	}
	var old indexFile
	if err := json.Unmarshal(raw, &old); err != nil {
		fail("解析旧索引失败: " + err.Error())
	}
	return old, true
}

// nextRevision 生成单调递增的索引版本。旧索引没有 revision 时从 1 开始，
// 兼容本次改造前已经发布的 schema 1 索引。
func nextRevision(prev indexFile, have bool) uint64 {
	if !have || prev.Revision == 0 {
		return 1
	}
	if prev.Revision == ^uint64(0) {
		fail("旧索引 revision 已达上限")
	}
	return prev.Revision + 1
}

// mergeIndex 把未参与本次构建的插件从旧索引沿用过来。
// 已被重新构建的插件以新结果为准，默认不会把版本降级（避免非 tag 发布盖掉 tag 版本）；
// allowDowngrade 为 true 时允许显式重置版本后覆盖旧索引。
// plugins.json 中已删除的插件不再保留。
func mergeIndex(fresh []indexPlugin, old indexFile, allowDowngrade bool) []indexPlugin {
	merged := map[string]indexPlugin{}
	for _, p := range fresh {
		merged[p.Kind+"|"+p.ID] = p
	}
	for _, p := range old.Plugins {
		key := p.Kind + "|" + p.ID
		if cur, ok := merged[key]; ok {
			if !allowDowngrade && compareVersion(cur.Version, p.Version) < 0 {
				merged[key] = p
			}
			continue
		}
		if !inManifest(p.Kind, p.ID) {
			continue
		}
		merged[key] = p
	}
	out := make([]indexPlugin, 0, len(merged))
	for _, p := range merged {
		out = append(out, p)
	}
	return out
}

func inManifest(kind, id string) bool {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return true
	}
	var m manifestFile
	if err := json.Unmarshal(raw, &m); err != nil {
		return true
	}
	for _, e := range m.Plugins {
		if e.Kind == kind && e.ID == id {
			return true
		}
	}
	return false
}

type metaInfo struct{ name, desc string }

func lookupMeta(kind, id string) (metaInfo, bool) {
	switch kind {
	case "dns":
		if p, ok := catalog.LookupDNS(id); ok {
			return metaInfo{name: p.LocalizedName(i18n.Default), desc: p.LocalizedDesc(i18n.Default)}, true
		}
	case "deploy":
		if p, ok := catalog.LookupDeployer(id); ok {
			return metaInfo{name: p.LocalizedName(i18n.Default), desc: p.LocalizedDesc(i18n.Default)}, true
		}
	case "notify":
		return metaInfo{name: id, desc: ""}, true
	}
	return metaInfo{}, false
}

func writeJSON(path string, v any) {
	f, err := os.Create(path)
	if err != nil {
		fail(err.Error())
	}
	defer f.Close()
	writeJSONTo(f, v)
	fmt.Fprintln(f)
}

func writeJSONTo(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fail(err.Error())
	}
}

func compareVersion(a, b string) int {
	parse := func(v string) ([3]int, string) {
		v = strings.TrimPrefix(strings.TrimSpace(v), "v")
		pre := ""
		if idx := strings.IndexAny(v, "-+"); idx >= 0 {
			pre = v[idx+1:]
			v = v[:idx]
		}
		var out [3]int
		for i, part := range strings.SplitN(v, ".", 3) {
			out[i], _ = strconv.Atoi(part)
		}
		return out, pre
	}
	ca, pa := parse(a)
	cb, pb := parse(b)
	for i := 0; i < 3; i++ {
		if ca[i] > cb[i] {
			return 1
		}
		if ca[i] < cb[i] {
			return -1
		}
	}
	if pa == "" && pb == "" {
		return 0
	}
	if pa == "" {
		return 1
	}
	if pb == "" {
		return -1
	}
	if pa > pb {
		return 1
	}
	if pa < pb {
		return -1
	}
	return 0
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, message)
	os.Exit(1)
}
