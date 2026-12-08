// Command pluginindex 提供插件文件哈希检查与校正。
//
// 检查顺序：
//  1. 从每个 Lua 首行读取配套文件哈希，与实际的 plugin.json / i18n.json /
//     icon.svg 比较；
//  2. 再计算每个 Lua 的 SHA-256，与 plugins/plugins.json 索引比较。
//
// 校正顺序：
//  1. 计算配套文件哈希并写回 Lua 首行；
//  2. 再计算 Lua 哈希并写入索引文件。
//
// 用法：
//
//	go run ./tools/pluginindex check   # 两阶段检查
//	go run ./tools/pluginindex fix     # 两阶段校正
//	go run ./tools/pluginindex -check  # check 的兼容写法
//	go run ./tools/pluginindex -write  # fix 的兼容写法
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	// SchemaVersion 是当前插件仓库索引版本。
	SchemaVersion = 3
	// FilesCommentPrefix 是写入 Lua 首行的配套文件哈希注释前缀。
	FilesCommentPrefix = "-- lactssl-plugin-files: "
	// defaultBaseURL 是官方插件仓库索引声明的原始文件下载基地址。
	defaultBaseURL = "https://raw.githubusercontent.com/AXmishell/LACTSSL-Lite/refs/heads/main/plugins/"
)

// companionFiles 是允许随插件分发的配套文件；其他文件不写入 Lua 注释。
var companionFiles = []string{"plugin.json", "i18n.json", "icon.svg"}

var (
	namePattern    = regexp.MustCompile(`(?m)^\s*name\s*=\s*"([^"]*)"`)
	versionPattern = regexp.MustCompile(`(?m)^\s*version\s*=\s*"([^"]*)"`)
	sha256Pattern  = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// Index 是 plugins/plugins.json 的根结构。
type Index struct {
	Schema      int     `json:"schema"`
	BaseURL     string  `json:"base_url,omitempty"`
	Description string  `json:"description,omitempty"`
	Plugins     []Entry `json:"plugins"`
}

// Entry 描述一个可安装的 Lua 插件目录。
// 索引只保存 Lua 哈希；配套文件哈希由 Lua 首行注释提供。
type Entry struct {
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Version string `json:"version"`
	Name    string `json:"name,omitempty"`
	Path    string `json:"path"`
	Lua     string `json:"lua"`
	SHA256  string `json:"sha256"`
}

// pluginInfo 是扫描插件目录得到的单个插件信息。
type pluginInfo struct {
	Kind       string
	ID         string
	Version    string
	Name       string
	Path       string
	Lua        string
	LuaPath    string
	Raw        []byte
	Companions map[string]string
}

func main() {
	args := os.Args[1:]
	command := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		command = strings.ToLower(strings.TrimSpace(args[0]))
		args = args[1:]
	}

	fs := flag.NewFlagSet("pluginindex", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	root := fs.String("root", "plugins/main", "插件源码根目录")
	indexPath := fs.String("index", "plugins/plugins.json", "索引文件路径")
	checkFlag := fs.Bool("check", false, "检查配套文件与索引哈希")
	writeFlag := fs.Bool("write", false, "校正配套文件与索引哈希")
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}
	if *checkFlag && *writeFlag {
		fmt.Fprintln(os.Stderr, "-check 与 -write 不能同时使用")
		os.Exit(2)
	}
	if *checkFlag {
		command = "check"
	}
	if *writeFlag {
		command = "fix"
	}
	if command == "" {
		command = "check"
	}

	switch command {
	case "check":
		if err := runCheck(*root, *indexPath); err != nil {
			fmt.Fprintln(os.Stderr, "检查失败:", err)
			os.Exit(1)
		}
	case "fix", "write":
		if err := runFix(*root, *indexPath); err != nil {
			fmt.Fprintln(os.Stderr, "校正失败:", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "未知命令 %q；可用命令: check、fix\n", command)
		os.Exit(2)
	}
}

// runCheck 先检查 Lua 声明的配套文件哈希，再检查索引中的 Lua 哈希。
func runCheck(root, indexPath string) error {
	plugins, err := scanPlugins(root)
	if err != nil {
		return err
	}

	// 第一阶段：Lua 首行声明的配套哈希 vs 实际配套文件。
	var stage1 []string
	for _, plugin := range plugins {
		key := plugin.Kind + "/" + plugin.ID
		declared, found, err := extractDeclaredFiles(plugin.Raw)
		if err != nil {
			stage1 = append(stage1, fmt.Sprintf("%s: %v", key, err))
			continue
		}
		if !found {
			stage1 = append(stage1, fmt.Sprintf("%s: 缺少 %q 注释", key, strings.TrimSpace(FilesCommentPrefix)))
			continue
		}
		for name, want := range declared {
			actual, exists := plugin.Companions[name]
			if !exists {
				stage1 = append(stage1, fmt.Sprintf("%s: Lua 声明了不存在的配套文件 %s", key, name))
				continue
			}
			if actual != want {
				stage1 = append(stage1, fmt.Sprintf("%s: %s 哈希不匹配（Lua %s，实际 %s）", key, name, want, actual))
			}
		}
		for name := range plugin.Companions {
			if _, exists := declared[name]; !exists {
				stage1 = append(stage1, fmt.Sprintf("%s: 配套文件 %s 未写入 Lua", key, name))
			}
		}
	}
	sort.Strings(stage1)
	fmt.Printf("[1/2] 配套文件哈希检查: %d 个插件，%d 个错误\n", len(plugins), len(stage1))
	printIssues(stage1)

	// 第二阶段：Lua 文件哈希 vs 插件索引。
	index, err := readIndexStrict(indexPath)
	if err != nil {
		return err
	}
	indexed := make(map[string]Entry, len(index.Plugins))
	for _, entry := range index.Plugins {
		indexed[entry.Kind+"/"+entry.ID] = entry
	}
	var stage2 []string
	seen := make(map[string]bool, len(plugins))
	for _, plugin := range plugins {
		key := plugin.Kind + "/" + plugin.ID
		seen[key] = true
		entry, ok := indexed[key]
		if !ok {
			stage2 = append(stage2, fmt.Sprintf("%s: 索引缺少该插件", key))
			continue
		}
		actual := luaHash(plugin.Raw)
		if entry.SHA256 != actual {
			stage2 = append(stage2, fmt.Sprintf("%s: Lua 哈希不匹配（索引 %s，实际 %s）", key, entry.SHA256, actual))
		}
		if entry.Path != plugin.Path || entry.Lua != plugin.Lua {
			stage2 = append(stage2, fmt.Sprintf("%s: 索引路径不一致（索引 %s/%s，实际 %s/%s）", key, entry.Path, entry.Lua, plugin.Path, plugin.Lua))
		}
	}
	for key := range indexed {
		if !seen[key] {
			stage2 = append(stage2, fmt.Sprintf("%s: 索引中存在磁盘已不存在的插件", key))
		}
	}
	sort.Strings(stage2)
	fmt.Printf("[2/2] 索引 Lua 哈希检查: %d 个插件，%d 个错误\n", len(plugins), len(stage2))
	printIssues(stage2)

	if len(stage1)+len(stage2) > 0 {
		return fmt.Errorf("共发现 %d 个哈希问题", len(stage1)+len(stage2))
	}
	return nil
}

// runFix 先校正 Lua 中的配套文件哈希，再校正索引中的 Lua 哈希。
func runFix(root, indexPath string) error {
	plugins, err := scanPlugins(root)
	if err != nil {
		return err
	}

	// 第一阶段：计算配套文件哈希并写回 Lua 首行。
	luaChanged := 0
	for i := range plugins {
		comment, err := filesComment(plugins[i].Companions)
		if err != nil {
			return err
		}
		final := prependComment(plugins[i].Raw, comment)
		if bytes.Equal(final, plugins[i].Raw) {
			continue
		}
		if err := os.WriteFile(plugins[i].LuaPath, final, 0o600); err != nil {
			return fmt.Errorf("写入 %s 失败: %w", plugins[i].LuaPath, err)
		}
		plugins[i].Raw = final
		luaChanged++
	}
	fmt.Printf("[1/2] 已校正 %d 个 Lua 文件的配套文件哈希\n", luaChanged)

	// 第二阶段：计算新的 Lua 哈希并写入索引。
	entries := make([]Entry, 0, len(plugins))
	for _, plugin := range plugins {
		entries = append(entries, Entry{
			Kind:    plugin.Kind,
			ID:      plugin.ID,
			Version: firstMatch(versionPattern, plugin.Raw),
			Name:    firstMatch(namePattern, plugin.Raw),
			Path:    plugin.Path,
			Lua:     plugin.Lua,
			SHA256:  luaHash(plugin.Raw),
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Kind != entries[j].Kind {
			return entries[i].Kind < entries[j].Kind
		}
		return entries[i].ID < entries[j].ID
	})

	index, err := readIndexLenient(indexPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	oldHashes := make(map[string]string)
	if err == nil {
		for _, entry := range index.Plugins {
			oldHashes[entry.Kind+"/"+entry.ID] = entry.SHA256
		}
	} else {
		index = Index{Schema: SchemaVersion, BaseURL: defaultBaseURL}
	}
	// 保留仓库自定义的顶层配置，只校正插件哈希。
	if index.Schema == 0 {
		index.Schema = SchemaVersion
	}
	if strings.TrimSpace(index.BaseURL) == "" {
		index.BaseURL = defaultBaseURL
	}
	indexChanged := 0
	for _, entry := range entries {
		if oldHashes[entry.Kind+"/"+entry.ID] != entry.SHA256 {
			indexChanged++
		}
	}
	index.Plugins = entries
	if err := writeIndex(indexPath, index); err != nil {
		return err
	}
	fmt.Printf("[2/2] 已写入索引 %d 个 Lua 哈希，其中变更 %d 个\n", len(entries), indexChanged)
	return nil
}

// scanPlugins 扫描插件目录并读取 Lua 与实际配套文件哈希。
func scanPlugins(root string) ([]pluginInfo, error) {
	kinds, err := subdirs(root)
	if err != nil {
		return nil, err
	}
	out := make([]pluginInfo, 0)
	for _, kind := range kinds {
		kindPath := filepath.Join(root, kind)
		ids, err := subdirs(kindPath)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			dir := filepath.Join(kindPath, id)
			luaName, err := singleLua(dir)
			if err != nil {
				return nil, err
			}
			luaPath := filepath.Join(dir, luaName)
			raw, err := os.ReadFile(luaPath)
			if err != nil {
				return nil, err
			}
			companions, err := companionHashes(dir)
			if err != nil {
				return nil, err
			}
			rel, err := filepath.Rel(filepath.Dir(root), luaPath)
			if err != nil {
				return nil, err
			}
			out = append(out, pluginInfo{
				Kind:       kind,
				ID:         id,
				Version:    firstMatch(versionPattern, raw),
				Name:       firstMatch(namePattern, raw),
				Path:       filepath.ToSlash(rel),
				Lua:        luaName,
				LuaPath:    luaPath,
				Raw:        raw,
				Companions: companions,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func subdirs(root string) ([]string, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") {
			out = append(out, entry.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

func singleLua(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	var found []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".lua") {
			continue
		}
		found = append(found, entry.Name())
	}
	switch len(found) {
	case 0:
		return "", fmt.Errorf("%s 中没有 Lua 插件脚本", dir)
	case 1:
		return found[0], nil
	default:
		return "", fmt.Errorf("%s 中存在多个 Lua 插件脚本: %s", dir, strings.Join(found, ", "))
	}
}

func companionHashes(dir string) (map[string]string, error) {
	hashes := make(map[string]string)
	for _, name := range companionFiles {
		path := filepath.Join(dir, name)
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(canonicalBytes(data))
		hashes[name] = hex.EncodeToString(sum[:])
	}
	if len(hashes) == 0 {
		return nil, nil
	}
	return hashes, nil
}

// extractDeclaredFiles 解析 Lua 首行配套文件哈希注释。
func extractDeclaredFiles(lua []byte) (map[string]string, bool, error) {
	for _, line := range strings.Split(string(lua), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if !strings.HasPrefix(line, FilesCommentPrefix) {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, FilesCommentPrefix))
		if payload == "" {
			return nil, true, errors.New("配套哈希注释内容为空")
		}
		var files map[string]string
		if err := json.Unmarshal([]byte(payload), &files); err != nil {
			return nil, true, fmt.Errorf("解析配套哈希注释失败: %w", err)
		}
		if files == nil {
			files = map[string]string{}
		}
		for name, hash := range files {
			if !allowedCompanion(name) {
				return nil, true, fmt.Errorf("不支持的配套文件 %q", name)
			}
			if !sha256Pattern.MatchString(hash) {
				return nil, true, fmt.Errorf("配套文件 %q 的哈希格式非法", name)
			}
		}
		return files, true, nil
	}
	return nil, false, nil
}

func allowedCompanion(name string) bool {
	for _, item := range companionFiles {
		if item == name {
			return true
		}
	}
	return false
}

func filesComment(files map[string]string) (string, error) {
	if files == nil {
		files = map[string]string{}
	}
	data, err := json.Marshal(files)
	if err != nil {
		return "", err
	}
	return FilesCommentPrefix + string(data), nil
}

// prependComment 把哈希注释放到脚本首行，并替换旧注释。
// 保留原文件的 CRLF/LF 行尾；没有旧注释时直接在最前面插入。
func prependComment(raw []byte, comment string) []byte {
	newline := []byte("\n")
	if bytes.Contains(raw, []byte("\r\n")) {
		newline = []byte("\r\n")
	}
	body := raw
	if bytes.HasPrefix(body, []byte(FilesCommentPrefix)) {
		if idx := bytes.Index(body, []byte("\n")); idx >= 0 {
			body = body[idx+1:]
			body = bytes.TrimPrefix(body, []byte("\r"))
		} else {
			body = nil
		}
	}
	out := make([]byte, 0, len(comment)+len(newline)+len(body))
	out = append(out, comment...)
	out = append(out, newline...)
	out = append(out, body...)
	return out
}

// canonicalBytes 把 CRLF 统一为 LF 后再参与哈希。
// Windows 工作区可能因 core.autocrlf 保存 CRLF，而 Git 与 CI 使用 LF；
// 只对换行做规范化可以让索引在不同平台上保持一致。
func canonicalBytes(data []byte) []byte {
	return bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
}

// luaHash 计算 Lua 文件按 LF 规范化后的 SHA-256。
func luaHash(data []byte) string {
	sum := sha256.Sum256(canonicalBytes(data))
	return hex.EncodeToString(sum[:])
}

func firstMatch(pattern *regexp.Regexp, data []byte) string {
	match := pattern.FindSubmatch(data)
	if len(match) < 2 {
		return ""
	}
	return string(match[1])
}

// readIndexStrict 严格解析索引：未知字段（例如旧版 files）直接拒绝。
func readIndexStrict(path string) (Index, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Index{}, err
	}
	var index Index
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&index); err != nil {
		return Index{}, fmt.Errorf("解析索引 %s 失败: %w", path, err)
	}
	return index, nil
}

// readIndexLenient 为校正流程读取旧索引，允许历史版本中的额外字段。
func readIndexLenient(path string) (Index, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Index{}, err
	}
	var index Index
	if err := json.Unmarshal(data, &index); err != nil {
		return Index{}, fmt.Errorf("解析索引 %s 失败: %w", path, err)
	}
	return index, nil
}

func writeIndex(path string, index Index) error {
	data, err := json.MarshalIndent(index, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o600)
}

func printIssues(issues []string) {
	for _, issue := range issues {
		fmt.Fprintln(os.Stderr, "  - "+issue)
	}
}
