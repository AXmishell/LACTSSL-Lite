package common

import (
	"os"
	"path/filepath"
	"testing"
)

const testScript = "print('scan')"

type testManifest struct {
	Digest string
}

func testScanOptions(dir string) ScanOptions[testManifest] {
	return ScanOptions[testManifest]{
		Dir:            dir,
		DirLabel:       "测试插件目录",
		DeclaredSHA256: func(m testManifest) string { return m.Digest },
		Validate:       func(testManifest) error { return nil },
		Inspect: func(string) (testManifest, error) {
			return testManifest{}, nil
		},
	}
}

func writeTestScript(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "sample.lua")
	if err := os.WriteFile(path, []byte(testScript), 0o600); err != nil {
		t.Fatalf("写入测试脚本失败: %v", err)
	}
	return path
}

func TestScanLoadsLuaScript(t *testing.T) {
	dir := t.TempDir()
	writeTestScript(t, dir)
	opts := testScanOptions(dir)
	calls := 0
	opts.Inspect = func(string) (testManifest, error) {
		calls++
		return testManifest{}, nil
	}
	candidates, errs, _ := Scan(opts)
	if len(errs) != 0 {
		t.Fatalf("Lua 脚本不应报错: %v", errs)
	}
	if len(candidates) != 1 {
		t.Fatalf("Lua 脚本应被加载，得到 %d 个候选", len(candidates))
	}
	if candidates[0].Path != filepath.Join(dir, "sample.lua") {
		t.Fatalf("候选路径异常: %s", candidates[0].Path)
	}
	if calls != 1 {
		t.Fatalf("加载时应当执行 manifest 探测，实际调用 %d 次", calls)
	}
}

func TestScanCachesManifestByDigest(t *testing.T) {
	dir := t.TempDir()
	writeTestScript(t, dir)
	opts := testScanOptions(dir)
	opts.ManifestCache = NewManifestCache[testManifest](4)
	calls := 0
	opts.Inspect = func(string) (testManifest, error) {
		calls++
		return testManifest{}, nil
	}
	for i := 0; i < 2; i++ {
		candidates, errs, _ := Scan(opts)
		if len(candidates) != 1 || len(errs) != 0 {
			t.Fatalf("第 %d 次扫描异常: candidates=%d errs=%v", i+1, len(candidates), errs)
		}
	}
	if calls != 1 {
		t.Fatalf("相同文件内容应命中 manifest 缓存，实际探测 %d 次", calls)
	}
	// 内容变化后摘要变化，必须重新探测。
	if err := os.WriteFile(filepath.Join(dir, "sample.lua"), []byte("print('changed')"), 0o600); err != nil {
		t.Fatalf("改写测试脚本失败: %v", err)
	}
	if _, errs, _ := Scan(opts); len(errs) != 0 {
		t.Fatalf("改写后扫描异常: %v", errs)
	}
	if calls != 2 {
		t.Fatalf("文件内容变化后应重新探测，实际探测 %d 次", calls)
	}
}

func TestManifestCacheEvictsOldest(t *testing.T) {
	cache := NewManifestCache[int](2)
	cache.Put("a", 1)
	cache.Put("b", 2)
	cache.Put("c", 3)
	if _, ok := cache.Get("a"); ok {
		t.Fatal("超出容量时应淘汰最早写入的条目")
	}
	if value, ok := cache.Get("c"); !ok || value != 3 {
		t.Fatalf("最新条目应保留，得到 %d/%v", value, ok)
	}
}

func TestScanSkipsSignatureFiles(t *testing.T) {
	dir := t.TempDir()
	writeTestScript(t, dir)
	opts := testScanOptions(dir)
	candidates, errs, _ := Scan(opts)
	if len(candidates) != 1 || len(errs) != 0 {
		t.Fatalf("基线扫描异常: candidates=%d errs=%v", len(candidates), errs)
	}
	// 历史遗留的 .sig 文件不是 .lua，不应被当成插件。
	if err := os.WriteFile(filepath.Join(dir, "orphan.lua.sig"), []byte("x\n"), 0o600); err != nil {
		t.Fatalf("写入签名文件失败: %v", err)
	}
	candidates, errs, _ = Scan(opts)
	if len(candidates) != 1 || len(errs) != 0 {
		t.Fatalf(".sig 文件不应参与扫描: candidates=%d errs=%v", len(candidates), errs)
	}
}

func TestScanIgnoresNonLuaFiles(t *testing.T) {
	dir := t.TempDir()
	writeTestScript(t, dir)
	// 原生可执行文件、无扩展名可执行文件与普通文本都必须被静默忽略。
	files := map[string]os.FileMode{
		"plugin.exe":   0o755,
		"plugin-noext": 0o755,
		"notes.txt":    0o600,
		"README":       0o600,
	}
	for name, mode := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("not a lua plugin"), mode); err != nil {
			t.Fatalf("写入 %s 失败: %v", name, err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("设置 %s 权限失败: %v", name, err)
		}
	}
	opts := testScanOptions(dir)
	calls := 0
	opts.Inspect = func(string) (testManifest, error) {
		calls++
		return testManifest{}, nil
	}
	candidates, errs, disabled := Scan(opts)
	if len(errs) != 0 {
		t.Fatalf("非 .lua 文件不应产生错误: %v", errs)
	}
	if len(candidates) != 1 {
		t.Fatalf("只应加载 .lua 脚本，得到 %d 个候选", len(candidates))
	}
	if calls != 1 {
		t.Fatalf("只应探测 .lua 脚本，实际探测 %d 次", calls)
	}
	if len(disabled) != 0 {
		t.Fatalf("非 .lua 文件不应出现在停用列表: %v", disabled)
	}
}

func TestScanCachesLuaManifestByDigest(t *testing.T) {
	dir := t.TempDir()
	writeTestScript(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "ignored.exe"), []byte("binary"), 0o755); err != nil {
		t.Fatalf("写入可执行文件失败: %v", err)
	}
	opts := testScanOptions(dir)
	opts.ManifestCache = NewManifestCache[testManifest](4)
	calls := 0
	opts.Inspect = func(string) (testManifest, error) {
		calls++
		return testManifest{}, nil
	}
	for i := 0; i < 2; i++ {
		candidates, errs, _ := Scan(opts)
		if len(candidates) != 1 || len(errs) != 0 {
			t.Fatalf("第 %d 次扫描异常: candidates=%d errs=%v", i+1, len(candidates), errs)
		}
	}
	if calls != 1 {
		t.Fatalf(".lua 脚本应命中缓存，实际探测 %d 次", calls)
	}
}
