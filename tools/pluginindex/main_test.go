package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPluginIndexMatchesDisk 保证 CI 在 go test ./... 阶段就能发现配套哈希
// 或索引 Lua 哈希与磁盘不一致。
func TestPluginIndexMatchesDisk(t *testing.T) {
	if err := runCheck("../../plugins/main", "../../plugins/plugins.json"); err != nil {
		t.Fatalf("插件哈希检查失败: %v", err)
	}
}

// TestIndexHashesAreLineEndingIndependent 校验 CRLF 与 LF 工作区生成相同哈希。
// Windows 默认 core.autocrlf=true，而 CI 使用 LF 检出；如果直接对原始字节
// 做哈希，提交后 CI 会因换行差异失败。
func TestIndexHashesAreLineEndingIndependent(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "dns", "example")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	const lua = "local plugin = {}\n"
	const plugin = "{\n  \"value\": \"example\"\n}\n"

	writeFiles := func(crlf bool) {
		write := func(name, content string) {
			if crlf {
				content = strings.ReplaceAll(content, "\n", "\r\n")
			}
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write("example.lua", lua)
		write("plugin.json", plugin)
	}

	writeFiles(true)
	crlfPlugins, err := scanPlugins(root)
	if err != nil {
		t.Fatal(err)
	}
	writeFiles(false)
	lfPlugins, err := scanPlugins(root)
	if err != nil {
		t.Fatal(err)
	}

	if len(crlfPlugins) != 1 || len(lfPlugins) != 1 {
		t.Fatalf("unexpected plugin count: crlf=%d lf=%d", len(crlfPlugins), len(lfPlugins))
	}
	if luaHash(crlfPlugins[0].Raw) != luaHash(lfPlugins[0].Raw) {
		t.Fatalf("lua hash differs between CRLF and LF")
	}
	if !sameHashes(crlfPlugins[0].Companions, lfPlugins[0].Companions) {
		t.Fatalf("companion hashes differ between CRLF and LF: %v vs %v", crlfPlugins[0].Companions, lfPlugins[0].Companions)
	}
}

// TestFixWritesLuaThenIndex 校验校正脚本先写 Lua 配套哈希，再写索引 Lua 哈希。
func TestFixWritesLuaThenIndex(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "plugins", "main")
	dir := filepath.Join(root, "dns", "example")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	luaPath := filepath.Join(dir, "example.lua")
	if err := os.WriteFile(luaPath, []byte("local plugin = {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "plugin.json"), []byte("{\n  \"value\": \"example\"\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(base, "plugins", "plugins.json")
	stale := Index{
		Schema:  SchemaVersion,
		BaseURL: "https://example.com/plugins/",
		Plugins: []Entry{{
			Kind:    "dns",
			ID:      "example",
			Version: "1.0.0",
			Path:    "main/dns/example/example.lua",
			Lua:     "example.lua",
			SHA256:  strings.Repeat("0", 64),
		}},
	}
	if err := writeIndex(indexPath, stale); err != nil {
		t.Fatal(err)
	}

	if err := runFix(root, indexPath); err != nil {
		t.Fatalf("runFix() error = %v", err)
	}

	lua, err := os.ReadFile(luaPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(lua), FilesCommentPrefix) {
		t.Fatalf("Lua 首行未写入配套哈希: %q", lua)
	}
	declared, found, err := extractDeclaredFiles(lua)
	if err != nil || !found {
		t.Fatalf("extractDeclaredFiles() found=%t err=%v", found, err)
	}
	actual, err := companionHashes(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !sameHashes(declared, actual) {
		t.Fatalf("Lua 配套哈希未校正: %v vs %v", declared, actual)
	}

	index, err := readIndexStrict(indexPath)
	if err != nil {
		t.Fatalf("readIndexStrict() error = %v", err)
	}
	if len(index.Plugins) != 1 || index.Plugins[0].SHA256 != luaHash(lua) {
		t.Fatalf("索引 Lua 哈希未校正: %+v", index.Plugins)
	}
	// 顶层仓库配置应保留。
	if index.BaseURL != "https://example.com/plugins/" {
		t.Fatalf("顶层索引配置被覆盖: %+v", index)
	}
	if err := runCheck(root, indexPath); err != nil {
		t.Fatalf("runCheck() after fix error = %v", err)
	}
}

// TestCheckStages 校验检查脚本能分别发现配套文件哈希与索引 Lua 哈希问题。
func TestCheckStages(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "plugins", "main")
	dir := filepath.Join(root, "dns", "example")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	luaPath := filepath.Join(dir, "example.lua")
	if err := os.WriteFile(luaPath, []byte("local plugin = {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pluginPath := filepath.Join(dir, "plugin.json")
	if err := os.WriteFile(pluginPath, []byte("{\n  \"value\": \"example\"\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(base, "plugins", "plugins.json")
	if err := writeIndex(indexPath, Index{Schema: SchemaVersion, Plugins: []Entry{{
		Kind: "dns", ID: "example", Version: "1.0.0",
		Path: "main/dns/example/example.lua", Lua: "example.lua",
		SHA256: strings.Repeat("0", 64),
	}}}); err != nil {
		t.Fatal(err)
	}

	// 索引哈希错误：第二阶段失败。
	if err := runCheck(root, indexPath); err == nil {
		t.Fatal("runCheck() succeeded, want index hash error")
	}

	// 校正后再篡改配套文件：第一阶段失败。
	if err := runFix(root, indexPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pluginPath, []byte("{\n  \"value\": \"tampered\"\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runCheck(root, indexPath); err == nil {
		t.Fatal("runCheck() succeeded, want companion hash error")
	}
}

func sameHashes(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for key, value := range a {
		if b[key] != value {
			return false
		}
	}
	return true
}
