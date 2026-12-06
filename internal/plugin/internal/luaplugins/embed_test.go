package luaplugins

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func TestMigrateFlatPluginsMovesLegacyScripts(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "alpha.lua"), "alpha")
	writeTestFile(t, filepath.Join(dir, "same.lua"), "same")
	writeTestFile(t, filepath.Join(dir, "same", "same.lua"), "same")
	writeTestFile(t, filepath.Join(dir, "conflict.lua"), "flat")
	writeTestFile(t, filepath.Join(dir, "conflict", "conflict.lua"), "directory")
	writeTestFile(t, filepath.Join(dir, "other.lua"), "other")
	writeTestFile(t, filepath.Join(dir, "other", "existing.lua"), "existing")
	writeTestFile(t, filepath.Join(dir, "empty-dir.lua"), "empty-dir")
	if err := os.Mkdir(filepath.Join(dir, "empty-dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(dir, ".hidden.lua"), "hidden")

	if err := MigrateFlatPlugins(dir); err != nil {
		t.Fatalf("MigrateFlatPlugins() error = %v", err)
	}

	assertTestFile(t, filepath.Join(dir, "alpha", "alpha.lua"), "alpha")
	assertMissing(t, filepath.Join(dir, "alpha.lua"))
	// 目录内已有相同内容：旧文件被清理，只保留一份。
	assertTestFile(t, filepath.Join(dir, "same", "same.lua"), "same")
	assertMissing(t, filepath.Join(dir, "same.lua"))
	// 内容冲突：两边都保留，等待管理员处理。
	assertTestFile(t, filepath.Join(dir, "conflict", "conflict.lua"), "directory")
	assertTestFile(t, filepath.Join(dir, "conflict.lua"), "flat")
	// 目录已有其它 Lua 脚本：不合并到同一插件目录。
	assertTestFile(t, filepath.Join(dir, "other", "existing.lua"), "existing")
	assertTestFile(t, filepath.Join(dir, "other.lua"), "other")
	// 空目录可以安全接收旧脚本。
	assertTestFile(t, filepath.Join(dir, "empty-dir", "empty-dir.lua"), "empty-dir")
	assertMissing(t, filepath.Join(dir, "empty-dir.lua"))
	// 隐藏文件不是插件。
	assertTestFile(t, filepath.Join(dir, ".hidden.lua"), "hidden")

	// 重复执行保持幂等。
	if err := MigrateFlatPlugins(dir); err != nil {
		t.Fatalf("second MigrateFlatPlugins() error = %v", err)
	}
}

func TestMigrateFlatPluginsMissingDirectory(t *testing.T) {
	if err := MigrateFlatPlugins(filepath.Join(t.TempDir(), "missing")); err != nil {
		t.Fatalf("MigrateFlatPlugins() error = %v", err)
	}
}

func TestInstallDNSFromEmbeddedBundle(t *testing.T) {
	dest := t.TempDir()
	names, err := InstallDNS(dest)
	if err != nil {
		t.Fatalf("InstallDNS() error = %v", err)
	}
	foundCloudflare := false
	for _, name := range names {
		if name == "cloudflare.lua" {
			foundCloudflare = true
			break
		}
	}
	if !foundCloudflare {
		t.Fatalf("InstallDNS() names do not include cloudflare.lua: %v", names)
	}
	for _, rel := range []string{
		filepath.Join("cloudflare", "cloudflare.lua"),
		filepath.Join("cloudflare", "plugin.json"),
		filepath.Join("cloudflare", "icon.svg"),
	} {
		if _, err := os.Stat(filepath.Join(dest, rel)); err != nil {
			t.Fatalf("installed %s missing: %v", rel, err)
		}
	}
}

func TestInstallPluginDirsCopiesMetadata(t *testing.T) {
	source := fstest.MapFS{
		"plugins/dns/foo/foo.lua":      &fstest.MapFile{Data: []byte("foo")},
		"plugins/dns/foo/plugin.json":  &fstest.MapFile{Data: []byte(`{"value":"foo"}`)},
		"plugins/dns/foo/i18n.json":    &fstest.MapFile{Data: []byte(`{"zh-CN":{}}`)},
		"plugins/dns/foo/icon.svg":     &fstest.MapFile{Data: []byte("<svg/>")},
		"plugins/dns/foo/readme.txt":   &fstest.MapFile{Data: []byte("ignored")},
		"plugins/dns/meta/plugin.json": &fstest.MapFile{Data: []byte(`{}`)},
	}
	dest := t.TempDir()
	names, err := installPluginDirs(source, "plugins/dns", dest)
	if err != nil {
		t.Fatalf("installPluginDirs() error = %v", err)
	}
	if len(names) != 1 || names[0] != "foo.lua" {
		t.Fatalf("installPluginDirs() names = %v, want [foo.lua]", names)
	}
	for _, name := range []string{"foo.lua", "plugin.json", "i18n.json", "icon.svg"} {
		if _, err := os.Stat(filepath.Join(dest, "foo", name)); err != nil {
			t.Fatalf("installed file %s missing: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dest, "foo", "readme.txt")); !os.IsNotExist(err) {
		t.Fatalf("unexpected non-plugin file installed: %v", err)
	}
	// 只有元数据的目录不安装。
	if _, err := os.Stat(filepath.Join(dest, "meta")); !os.IsNotExist(err) {
		t.Fatalf("metadata-only directory installed: %v", err)
	}
}

func TestInstallPluginDirsRejectsMultipleLuaFiles(t *testing.T) {
	source := fstest.MapFS{
		"plugins/dns/broken/a.lua": &fstest.MapFile{Data: []byte("a")},
		"plugins/dns/broken/b.lua": &fstest.MapFile{Data: []byte("b")},
	}
	_, err := installPluginDirs(source, "plugins/dns", t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "多个 Lua 脚本") {
		t.Fatalf("installPluginDirs() error = %v, want multiple Lua error", err)
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func assertTestFile(t *testing.T, path, want string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if string(raw) != want {
		t.Fatalf("%s = %q, want %q", path, raw, want)
	}
}

func assertMissing(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("%s still exists, stat error = %v", path, err)
	}
}
