package api

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

func TestCleanArchiveEntryRejectsTraversal(t *testing.T) {
	cases := []string{
		"../evil.lua",
		"dir/../../evil.lua",
		"/etc/passwd",
		"C:/Windows/evil.lua",
		"dir\\..\\evil.lua",
	}
	for _, name := range cases {
		if _, _, err := cleanArchiveEntry(name); err == nil {
			t.Fatalf("cleanArchiveEntry(%q) succeeded, want error", name)
		}
	}
}

func TestCleanArchiveEntrySkipsHidden(t *testing.T) {
	if _, skip, err := cleanArchiveEntry("__MACOSX/plugin/._x.lua"); err != nil || !skip {
		t.Fatalf("cleanArchiveEntry(MACOSX) = skip %v, err %v", skip, err)
	}
	if _, skip, err := cleanArchiveEntry(".git/config"); err != nil || !skip {
		t.Fatalf("cleanArchiveEntry(hidden) = skip %v, err %v", skip, err)
	}
	got, skip, err := cleanArchiveEntry("plugins\\demo/demo.lua")
	if err != nil || skip || got != "plugins/demo/demo.lua" {
		t.Fatalf("cleanArchiveEntry(plugin) = %q, skip %v, err %v", got, skip, err)
	}
}

func TestCollectArchivePluginSources(t *testing.T) {
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "demo", "demo.lua"), "return {}")
	writeTestFile(t, filepath.Join(root, "demo", "plugin.json"), "{}")
	writeTestFile(t, filepath.Join(root, "wrapper", "other", "other.lua"), "return {}")
	writeTestFile(t, filepath.Join(root, "wrapper", "other", "i18n.json"), "{}")
	// 外层目录中的散落文件应被忽略。
	writeTestFile(t, filepath.Join(root, "README.md"), "readme")

	sources, err := collectArchivePluginSources(root)
	if err != nil {
		t.Fatalf("collectArchivePluginSources() error = %v", err)
	}
	if len(sources) != 2 {
		t.Fatalf("collectArchivePluginSources() = %d sources, want 2", len(sources))
	}
	names := map[string]string{}
	for _, src := range sources {
		names[src.dirName] = src.lua
	}
	if names["demo"] != "demo.lua" || names["other"] != "other.lua" {
		t.Fatalf("unexpected sources: %#v", names)
	}
}

func TestExtractPluginArchiveRejectsSymlink(t *testing.T) {
	archivePath := filepath.Join(t.TempDir(), "plugin.zip")
	file, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(file)
	header := &zip.FileHeader{Name: "demo/link"}
	header.SetMode(os.ModeSymlink | 0o777)
	if _, err := writer.CreateHeader(header); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := extractPluginArchive(archivePath, t.TempDir()); err == nil {
		t.Fatal("extractPluginArchive() accepted a symlink entry")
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
