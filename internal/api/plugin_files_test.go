package api

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTestLua(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("create dir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
}

func TestResolvePluginLuaPath(t *testing.T) {
	t.Run("legacy flat file", func(t *testing.T) {
		root := t.TempDir()
		flat := filepath.Join(root, "flat.lua")
		writeTestLua(t, flat, "return {}")

		got, err := resolvePluginLuaPath(root, "flat.lua")
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		if filepath.Clean(got) != filepath.Clean(flat) {
			t.Fatalf("got %q, want %q", got, flat)
		}
	})

	t.Run("id derived directory", func(t *testing.T) {
		root := t.TempDir()
		nested := filepath.Join(root, "provider", "provider.lua")
		writeTestLua(t, nested, "return {}")

		got, err := resolvePluginLuaPath(root, "provider.lua")
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		if filepath.Clean(got) != filepath.Clean(nested) {
			t.Fatalf("got %q, want %q", got, nested)
		}
	})

	t.Run("arbitrary directory name", func(t *testing.T) {
		root := t.TempDir()
		nested := filepath.Join(root, "manifest-id", "uploaded-name.lua")
		writeTestLua(t, nested, "return {}")

		got, err := resolvePluginLuaPath(root, "uploaded-name.lua")
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		if filepath.Clean(got) != filepath.Clean(nested) {
			t.Fatalf("got %q, want %q", got, nested)
		}
	})

	t.Run("deterministic first directory", func(t *testing.T) {
		root := t.TempDir()
		first := filepath.Join(root, "aaa", "shared.lua")
		second := filepath.Join(root, "zzz", "shared.lua")
		writeTestLua(t, first, "return {}")
		writeTestLua(t, second, "return {}")

		got, err := resolvePluginLuaPath(root, "shared.lua")
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		if filepath.Clean(got) != filepath.Clean(first) {
			t.Fatalf("got %q, want %q", got, first)
		}
	})

	t.Run("hidden directory skipped", func(t *testing.T) {
		root := t.TempDir()
		writeTestLua(t, filepath.Join(root, ".hidden", "secret.lua"), "return {}")

		got, err := resolvePluginLuaPath(root, "secret.lua")
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		want := filepath.Join(root, "secret.lua")
		if filepath.Clean(got) != filepath.Clean(want) {
			t.Fatalf("got %q, want fallback %q", got, want)
		}
	})

	t.Run("rejects path traversal", func(t *testing.T) {
		root := t.TempDir()
		if _, err := resolvePluginLuaPath(root, "../evil.lua"); err == nil {
			t.Fatal("expected traversal error")
		}
	})
}
