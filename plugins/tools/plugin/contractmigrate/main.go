// contractmigrate 把官方 v1 Lua 插件清单批量迁移到 v2 契约。
//
// 用法：
//
//	go run ./plugins/tools/plugin/contractmigrate -kind dns -write
//	go run ./plugins/tools/plugin/contractmigrate -kind deploy -write
//	go run ./plugins/tools/plugin/contractmigrate -kind notify -write
//
// 默认只打印计划；加 -write 才会修改文件。迁移后会通过 __describe 重新
// 读取新清单并执行契约校验，失败时保留原文件。
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/yuin/gopher-lua/ast"
	"github.com/yuin/gopher-lua/parse"

	pluginapi "lactssl/internal/plugin"
	contract "lactssl/pluginsdk/contract"
)

func main() {
	// 让迁移器自身充当 Lua runner，避免依赖预先构建的主程序。
	if len(os.Args) > 1 && os.Args[1] == "__lua_run" {
		os.Exit(pluginapi.RunLuaMain(os.Args[2:]))
	}
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("contractmigrate", flag.ContinueOnError)
	kindFlag := fs.String("kind", "", "插件类别: dns|deploy|notify（必填）")
	dirFlag := fs.String("dir", "", "脚本目录；默认 plugins/main/plugins/<kind>")
	writeFlag := fs.Bool("write", false, "写入迁移结果；默认只打印计划")
	timeoutFlag := fs.Duration("timeout", 15*time.Second, "单个脚本探测超时")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	kind := contract.Kind(strings.TrimSpace(*kindFlag))
	if !kind.Valid() {
		fmt.Fprintln(os.Stderr, "contractmigrate: -kind 必须是 dns、deploy 或 notify")
		return 2
	}
	dir := strings.TrimSpace(*dirFlag)
	if dir == "" {
		dir = filepath.Join("plugins", "main", "plugins", string(kind))
	}
	files, err := collectLuaFiles(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "contractmigrate: %v\n", err)
		return 2
	}
	if len(files) == 0 {
		fmt.Fprintf(os.Stderr, "contractmigrate: %s 下没有 .lua 文件\n", dir)
		return 2
	}

	ctx := context.Background()
	var migrated, skipped, failed int
	for _, path := range files {
		status, err := migrateOne(ctx, kind, path, *writeFlag, *timeoutFlag)
		switch {
		case err != nil:
			failed++
			fmt.Printf("%s: FAIL %v\n", path, err)
		case status == "skip":
			skipped++
			fmt.Printf("%s: skip (already v2)\n", path)
		case *writeFlag:
			migrated++
			fmt.Printf("%s: migrated\n", path)
		default:
			migrated++
			fmt.Printf("%s: would migrate\n", path)
		}
	}
	fmt.Printf("\n%s: migrated=%d skipped=%d failed=%d\n", kind, migrated, skipped, failed)
	if failed > 0 {
		return 1
	}
	return 0
}

// collectLuaFiles 收集目录下的 .lua 文件。兼容新旧布局：根目录直接存放
// 脚本时扫描平铺文件，新布局则扫描每个插件子目录中的 <id>.lua（仅一层）。
func collectLuaFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		if entry.IsDir() {
			children, err := os.ReadDir(path)
			if err != nil {
				return nil, err
			}
			for _, child := range children {
				if child.IsDir() || !strings.EqualFold(filepath.Ext(child.Name()), ".lua") {
					continue
				}
				files = append(files, filepath.Join(path, child.Name()))
			}
			continue
		}
		if strings.EqualFold(filepath.Ext(entry.Name()), ".lua") {
			files = append(files, path)
		}
	}
	sort.Strings(files)
	return files, nil
}

func migrateOne(ctx context.Context, kind contract.Kind, path string, write bool, timeout time.Duration) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sourceManifest, err := inspectV1(kind, path)
	if err != nil {
		return "", err
	}
	if contract.IsV2(sourceManifest.Schema) {
		return "skip", nil
	}

	start, end, err := manifestLines(raw)
	if err != nil {
		return "", err
	}
	id := strings.ToLower(strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)))
	version := normalizeVersion(sourceManifest.Version)
	interfaces, permissions := inferCapabilities(kind, string(raw), sourceManifest.Capabilities)
	metadata, err := metadataFor(kind, sourceManifest)
	if err != nil {
		return "", err
	}
	rendered := renderManifest(id, sourceManifest.Name, version, interfaces, permissions, metadata)
	lines := strings.Split(string(raw), "\n")
	if start < 1 || end > len(lines) || start > end {
		return "", fmt.Errorf("manifest 行范围非法: %d-%d", start, end)
	}
	newLines := make([]string, 0, len(lines)-(end-start+1)+strings.Count(rendered, "\n"))
	newLines = append(newLines, lines[:start-1]...)
	newLines = append(newLines, strings.Split(strings.TrimSuffix(rendered, "\n"), "\n")...)
	newLines = append(newLines, lines[end:]...)
	next := strings.Join(newLines, "\n")

	// 先解析，确保替换后的 Lua 语法合法。
	if _, err := parse.Parse(bytes.NewReader([]byte(next)), path); err != nil {
		return "", fmt.Errorf("迁移后 Lua 语法错误: %w", err)
	}
	if !write {
		return "plan", nil
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), ".contractmigrate-*.tmp")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.WriteString(next); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := validateMigrated(ctx, kind, tmpPath, timeout); err != nil {
		return "", fmt.Errorf("迁移结果校验失败: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return "", err
	}
	return "migrated", nil
}

// sourceManifest 是 v1 清单的公共字段，供迁移器生成 v2 清单。
type sourceManifest struct {
	Schema       string
	Name         string
	Version      string
	Capabilities []string
	List         any
	ListKey      string
}

func inspectV1(kind contract.Kind, path string) (sourceManifest, error) {
	switch kind {
	case contract.KindDNS:
		manifest, _, err := pluginapi.InspectDNSScript(path, pluginapi.DNSDiscoverConfig{})
		if err != nil {
			return sourceManifest{}, err
		}
		return sourceManifest{
			Schema:       manifest.Schema,
			Name:         manifest.Name,
			Version:      manifest.Version,
			Capabilities: manifest.Capabilities,
			List:         manifest.Providers,
			ListKey:      "providers",
		}, nil
	case contract.KindDeploy:
		manifest, _, err := pluginapi.InspectDeployScript(path, pluginapi.DeployDiscoverConfig{})
		if err != nil {
			return sourceManifest{}, err
		}
		return sourceManifest{
			Schema:       manifest.Schema,
			Name:         manifest.Name,
			Version:      manifest.Version,
			Capabilities: manifest.Capabilities,
			List:         manifest.Deployers,
			ListKey:      "deployers",
		}, nil
	case contract.KindNotify:
		manifest, _, err := pluginapi.InspectNotifyScript(path, pluginapi.NotifyDiscoverConfig{})
		if err != nil {
			return sourceManifest{}, err
		}
		return sourceManifest{
			Schema:       manifest.Schema,
			Name:         manifest.Name,
			Version:      manifest.Version,
			Capabilities: nil,
			List:         manifest.Channels,
			ListKey:      "channels",
		}, nil
	default:
		return sourceManifest{}, fmt.Errorf("未知插件类别: %s", kind)
	}
}

// manifestLines 返回 `plugin.manifest = { ... }` 语句覆盖的 1-based 行范围。
func manifestLines(raw []byte) (int, int, error) {
	chunk, err := parse.Parse(bytes.NewReader(raw), "plugin.lua")
	if err != nil {
		return 0, 0, fmt.Errorf("解析 Lua 失败: %w", err)
	}
	for _, stmt := range chunk {
		assign, ok := stmt.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != 1 {
			continue
		}
		if isPluginManifest(assign.Lhs[0]) {
			start := assign.Line()
			end := assign.LastLine()
			if end <= start {
				end, err = scanManifestEnd(raw, start)
				if err != nil {
					return 0, 0, err
				}
			}
			return start, end, nil
		}
	}
	return 0, 0, fmt.Errorf("未找到 plugin.manifest 赋值")
}

// scanManifestEnd 从 manifest 赋值所在行开始做一次轻量 Lua 词法扫描，
// 返回表字面量闭合 `}` 所在行。gopher-lua 的 AST 并不总是填充 LastLine。
func scanManifestEnd(raw []byte, start int) (int, error) {
	lines := strings.Split(string(raw), "\n")
	if start < 1 || start > len(lines) {
		return 0, fmt.Errorf("manifest 起始行非法: %d", start)
	}
	depth := 0
	inString := false
	inLong := false
	comment := false
	for index := start - 1; index < len(lines); index++ {
		line := lines[index]
		comment = false
		for pos := 0; pos < len(line); pos++ {
			char := line[pos]
			if comment {
				break
			}
			if inLong {
				if strings.HasPrefix(line[pos:], "]]") {
					inLong = false
					pos++
				}
				continue
			}
			if inString {
				if char == '\\' {
					pos++
					continue
				}
				if char == '"' {
					inString = false
				}
				continue
			}
			if char == '-' && pos+1 < len(line) && line[pos+1] == '-' {
				comment = true
				break
			}
			if char == '"' {
				inString = true
				continue
			}
			if char == '[' && pos+1 < len(line) && line[pos+1] == '[' {
				inLong = true
				pos++
				continue
			}
			switch char {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					return index + 1, nil
				}
			}
		}
	}
	return 0, fmt.Errorf("manifest 表字面量未闭合")
}

func isPluginManifest(expr ast.Expr) bool {
	attr, ok := expr.(*ast.AttrGetExpr)
	if !ok {
		return false
	}
	object, ok := attr.Object.(*ast.IdentExpr)
	if !ok || object.Value != "plugin" {
		return false
	}
	key, ok := attr.Key.(*ast.StringExpr)
	return ok && key.Value == "manifest"
}

func normalizeVersion(raw string) string {
	raw = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "v"))
	if raw == "" {
		raw = "1.0.0"
	}
	if regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$`).MatchString(raw) {
		return raw
	}
	parts := strings.Split(raw, ".")
	for len(parts) < 3 {
		parts = append(parts, "0")
	}
	for i := range parts {
		if parts[i] == "" {
			parts[i] = "0"
		}
	}
	return strings.Join(parts[:3], ".")
}

// inferCapabilities 根据脚本类别、已实现方法和实际使用的 lactssl 模块推断
// v2 接口与权限。迁移阶段对 HTTP 插件同时授予 http/https/private，以保持
// v1 无权限限制时的行为；后续可按脚本实际目标收紧。
func inferCapabilities(kind contract.Kind, text string, scriptCapabilities []string) ([]interfaceSpec, []string) {
	permissions := map[string]bool{}
	add := func(names ...string) {
		for _, name := range names {
			if name != "" {
				permissions[name] = true
			}
		}
	}
	hasFunc := func(name string) bool {
		return regexp.MustCompile(`(?m)^\s*function\s+plugin\.`+regexp.QuoteMeta(name)+`\s*\(`).MatchString(text) ||
			regexp.MustCompile(`(?m)^\s*plugin\.`+regexp.QuoteMeta(name)+`\s*=\s*function\s*\(`).MatchString(text)
	}
	hasModule := func(name string) bool {
		return strings.Contains(text, "lactssl."+name)
	}

	var interfaces []interfaceSpec
	switch kind {
	case contract.KindDNS:
		interfaces = append(interfaces, interfaceSpec{Name: contract.InterfaceDNSProvider, Version: "1", Methods: []string{"present", "cleanup"}})
		add(string(contract.PermissionDNSWrite))
		if hasFunc("verify") {
			name := contract.InterfaceVerifyRead
			if strings.Contains(text, "verify-write-v1") {
				name = contract.InterfaceVerifyWrite
			}
			interfaces = append(interfaces, interfaceSpec{Name: name, Version: "1", Methods: []string{"verify"}})
		}
	case contract.KindDeploy:
		interfaces = append(interfaces, interfaceSpec{Name: contract.InterfaceDeployer, Version: "1", Methods: []string{"deploy"}})
		if hasFunc("verify") {
			interfaces = append(interfaces, interfaceSpec{Name: contract.InterfaceVerifyRead, Version: "1", Methods: []string{"verify"}})
		}
		if hasFunc("plan") {
			interfaces = append(interfaces, interfaceSpec{Name: contract.InterfacePlanner, Version: "1", Methods: []string{"plan"}})
		}
		if hasFunc("options") {
			interfaces = append(interfaces, interfaceSpec{Name: contract.InterfaceOptions, Version: "1", Methods: []string{"options"}})
		}
		if hasFunc("challenge") {
			interfaces = append(interfaces, interfaceSpec{Name: contract.InterfaceChallenger, Version: "1", Methods: []string{"challenge"}})
		}
		if strings.Contains(text, "sm2-deploy-v1") || containsString(scriptCapabilities, "sm2-deploy-v1") {
			interfaces = append(interfaces, interfaceSpec{Name: contract.InterfaceSM2Deploy, Version: "1"})
			add(string(contract.PermissionCryptoSM2))
		}
	case contract.KindNotify:
		interfaces = append(interfaces, interfaceSpec{Name: contract.InterfaceNotifier, Version: "1", Methods: []string{"send"}})
	}

	if hasModule("http") || hasModule("notify") {
		add(
			string(contract.PermissionNetworkHTTP),
			string(contract.PermissionNetworkHTTPS),
			string(contract.PermissionNetworkPrivate),
		)
	}
	if hasModule("dns") {
		add(string(contract.PermissionDNSRead))
	}
	if hasModule("notify") {
		add(string(contract.PermissionNotifySend))
	}
	if hasModule("smtp") {
		add(string(contract.PermissionSMTP))
	}
	if hasModule("ftp") {
		add(string(contract.PermissionFTP))
	}

	permissionList := make([]string, 0, len(permissions))
	for permission := range permissions {
		permissionList = append(permissionList, permission)
	}
	sort.Strings(permissionList)
	return interfaces, permissionList
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), target) {
			return true
		}
	}
	return false
}

func metadataFor(kind contract.Kind, source sourceManifest) (any, error) {
	raw, err := json.Marshal(source.List)
	if err != nil {
		return nil, fmt.Errorf("编码 %s 元数据失败: %w", source.ListKey, err)
	}
	var list any
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return map[string]any{source.ListKey: list}, nil
}

type interfaceSpec struct {
	Name    string
	Version string
	Methods []string
}

func renderManifest(id, name, version string, interfaces []interfaceSpec, permissions []string, metadata any) string {
	var b strings.Builder
	b.WriteString("plugin.manifest = {\n")
	fmt.Fprintf(&b, "  schema = %s,\n", luaString(contract.Schema))
	fmt.Fprintf(&b, "  kind = %s,\n", luaString(string(kindFromInterfaces(interfaces))))
	fmt.Fprintf(&b, "  id = %s,\n", luaString(id))
	if strings.TrimSpace(name) != "" {
		fmt.Fprintf(&b, "  name = %s,\n", luaString(name))
	}
	fmt.Fprintf(&b, "  version = %s,\n", luaString(version))
	fmt.Fprintf(&b, "  runtime = %s,\n", luaString(contract.RuntimeLua))
	b.WriteString("  interfaces = {\n")
	for _, item := range interfaces {
		fmt.Fprintf(&b, "    { name = %s, version = %s", luaString(item.Name), luaString(item.Version))
		if len(item.Methods) > 0 {
			methods := make([]string, len(item.Methods))
			for i, method := range item.Methods {
				methods[i] = luaString(method)
			}
			fmt.Fprintf(&b, ", methods = { %s }", strings.Join(methods, ", "))
		}
		b.WriteString(" },\n")
	}
	b.WriteString("  },\n")
	if len(permissions) > 0 {
		quoted := make([]string, len(permissions))
		for i, permission := range permissions {
			quoted[i] = luaString(permission)
		}
		fmt.Fprintf(&b, "  permissions = { %s },\n", strings.Join(quoted, ", "))
	}
	b.WriteString("  metadata = ")
	b.WriteString(renderLua(metadata, 2))
	b.WriteString(",\n}\n")
	return b.String()
}

// kindFromInterfaces 从核心接口反推 kind，仅用于渲染把 kind 作为已知值。
func kindFromInterfaces(interfaces []interfaceSpec) contract.Kind {
	for _, item := range interfaces {
		switch item.Name {
		case contract.InterfaceDNSProvider:
			return contract.KindDNS
		case contract.InterfaceDeployer:
			return contract.KindDeploy
		case contract.InterfaceNotifier:
			return contract.KindNotify
		}
	}
	return ""
}

func renderLua(value any, indent int) string {
	pad := strings.Repeat(" ", indent)
	switch item := value.(type) {
	case nil:
		return "nil"
	case bool:
		if item {
			return "true"
		}
		return "false"
	case string:
		return luaString(item)
	case float64:
		return strconv.FormatFloat(item, 'f', -1, 64)
	case map[string]any:
		if len(item) == 0 {
			return "{}"
		}
		keys := make([]string, 0, len(item))
		for key := range item {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		var b strings.Builder
		b.WriteString("{\n")
		for _, key := range keys {
			fmt.Fprintf(&b, "%s  %s = %s,\n", pad, luaKey(key), renderLua(item[key], indent+2))
		}
		b.WriteString(pad + "}")
		return b.String()
	case []any:
		if len(item) == 0 {
			return "{}"
		}
		var b strings.Builder
		b.WriteString("{\n")
		for _, entry := range item {
			fmt.Fprintf(&b, "%s  %s,\n", pad, renderLua(entry, indent+2))
		}
		b.WriteString(pad + "}")
		return b.String()
	default:
		return luaString(fmt.Sprint(item))
	}
}

func luaKey(key string) string {
	if regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`).MatchString(key) {
		return key
	}
	return "[" + luaString(key) + "]"
}

func luaString(value string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range value {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\%03d`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func validateMigrated(ctx context.Context, kind contract.Kind, path string, timeout time.Duration) error {
	// 先走宿主发现路径：manifest 动作 + NormalizeV2 + validateManifest。
	if _, err := inspectV1(kind, path); err != nil {
		return fmt.Errorf("宿主清单校验失败: %w", err)
	}
	describe, err := pluginapi.DescribeContractScript(ctx, path, timeout)
	if err != nil {
		return err
	}
	if err := describe.Manifest.ValidateForKind(kind); err != nil {
		return err
	}
	if err := describe.Manifest.Negotiate(contract.DefaultHostSupport()); err != nil {
		return err
	}
	have := map[string]bool{}
	for _, method := range describe.Methods {
		have[method] = true
	}
	var missing []string
	for _, ref := range describe.Manifest.Interfaces {
		for _, method := range describe.Manifest.Methods(ref.Name) {
			if !have[method] {
				missing = append(missing, ref.Name+"."+method)
			}
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("缺少已实现方法: %s", strings.Join(missing, ", "))
	}
	return nil
}
