package luaplugins

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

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
