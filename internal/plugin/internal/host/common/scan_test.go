package common

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lactssl/internal/plugin/internal/runtime/discovery"
)

type scanTestManifest struct {
	ID string
}

func scanTestOptions(dir string) ScanOptions[scanTestManifest] {
	return ScanOptions[scanTestManifest]{
		Dir:            dir,
		DirLabel:       "测试插件目录",
		DeclaredSHA256: func(scanTestManifest) string { return "" },
		Validate:       func(scanTestManifest) error { return nil },
		Inspect: func(path string) (scanTestManifest, error) {
			return scanTestManifest{ID: strings.TrimSuffix(filepath.Base(path), ".lua")}, nil
		},
	}
}

func TestScanAcceptsPluginDirs(t *testing.T) {
	dir := t.TempDir()
	// 插件根目录下的普通 Lua 文件不再作为插件加载。
	if err := os.WriteFile(filepath.Join(dir, "stray.lua"), []byte("stray"), 0o600); err != nil {
		t.Fatal(err)
	}
	pluginDir := filepath.Join(dir, "modern")
	if err := os.Mkdir(pluginDir, 0o700); err != nil {
		t.Fatal(err)
	}
	newScript := filepath.Join(pluginDir, "modern.lua")
	if err := os.WriteFile(newScript, []byte("modern"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 插件目录中的非 Lua 文件不参与扫描。
	if err := os.WriteFile(filepath.Join(pluginDir, "plugin.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 只有元数据、没有 Lua 的目录直接忽略。
	if err := os.Mkdir(filepath.Join(dir, "metadata-only"), 0o700); err != nil {
		t.Fatal(err)
	}
	disabledDir := filepath.Join(dir, "disabled")
	if err := os.Mkdir(disabledDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(disabledDir, "disabled.lua"), []byte("disabled"), 0o600); err != nil {
		t.Fatal(err)
	}

	digest, err := discovery.FileSHA256(newScript)
	if err != nil {
		t.Fatal(err)
	}
	opts := scanTestOptions(dir)
	// 期望摘要与停用设置都按 Lua 文件名匹配，而不是路径。
	opts.ExpectedDigests = map[string]string{"modern.lua": digest}
	opts.DisabledFiles = []string{"disabled.lua"}

	candidates, errs, disabled := Scan(opts)
	if len(errs) != 0 {
		t.Fatalf("Scan() errors = %v", errs)
	}
	if len(candidates) != 1 {
		t.Fatalf("Scan() candidates = %d, want 1", len(candidates))
	}
	if candidates[0].Name != "modern.lua" || candidates[0].Path != newScript {
		t.Fatalf("Scan() candidate = %+v, want Name=modern.lua Path=%s", candidates[0], newScript)
	}
	if len(disabled) != 1 || disabled[0] != "disabled.lua" {
		t.Fatalf("Scan() disabled = %v, want [disabled.lua]", disabled)
	}
}

func TestScanRejectsMultipleLuaFilesInPluginDir(t *testing.T) {
	dir := t.TempDir()
	pluginDir := filepath.Join(dir, "broken")
	if err := os.Mkdir(pluginDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a.lua", "b.lua"} {
		if err := os.WriteFile(filepath.Join(pluginDir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	candidates, errs, _ := Scan(scanTestOptions(dir))
	if len(candidates) != 0 {
		t.Fatalf("Scan() candidates = %v, want none", candidates)
	}
	if len(errs) != 1 || !strings.Contains(errs[0], "多个 Lua 脚本") {
		t.Fatalf("Scan() errors = %v, want multiple Lua error", errs)
	}
}

func TestScanExpectedDigestUsesLuaFileName(t *testing.T) {
	dir := t.TempDir()
	pluginDir := filepath.Join(dir, "digest")
	if err := os.Mkdir(pluginDir, 0o700); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(pluginDir, "digest.lua")
	if err := os.WriteFile(script, []byte("digest"), 0o600); err != nil {
		t.Fatal(err)
	}

	opts := scanTestOptions(dir)
	opts.ExpectedDigests = map[string]string{
		// 只有文件名能命中；用完整路径作键不应生效。
		script: strings.Repeat("0", 64),
	}
	candidates, errs, _ := Scan(opts)
	if len(candidates) != 1 || len(errs) != 0 {
		t.Fatalf("Scan() candidates = %d errors = %v, want path key ignored", len(candidates), errs)
	}

	opts.ExpectedDigests = map[string]string{"digest.lua": strings.Repeat("0", 64)}
	candidates, errs, _ = Scan(opts)
	if len(candidates) != 0 || len(errs) != 1 || !strings.Contains(errs[0], "摘要") {
		t.Fatalf("Scan() candidates = %d errors = %v, want digest mismatch", len(candidates), errs)
	}
}

func TestScanRejectsSymlinkPluginDir(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "plugins")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	realDir := filepath.Join(root, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "real.lua"), []byte("real"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Skipf("当前平台无法创建符号链接: %v", err)
	}

	candidates, errs, _ := Scan(scanTestOptions(dir))
	if len(candidates) != 0 {
		t.Fatalf("Scan() candidates = %v, want none", candidates)
	}
	if len(errs) != 1 || !strings.Contains(errs[0], "符号链接") {
		t.Fatalf("Scan() errors = %v, want symlink error", errs)
	}
}
