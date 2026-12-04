package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"lactssl/internal/config"
)

func TestProtectedPaths(t *testing.T) {
	t.Run("相对配置文件只保护文件本身", func(t *testing.T) {
		cfg := &config.Config{File: "config.yaml"}
		paths := protectedPaths(cfg, "")
		if !slices.Contains(paths, "config.yaml") {
			t.Fatalf("protectedPaths = %v，应包含配置文件 config.yaml", paths)
		}
		if slices.Contains(paths, ".") {
			t.Fatalf("protectedPaths = %v，不应把当前目录整体列为受保护目录", paths)
		}
		if !slices.Contains(paths, config.DataDir) {
			t.Fatalf("protectedPaths = %v，应包含数据目录 %s", paths, config.DataDir)
		}
	})

	t.Run("绝对配置目录与程序目录", func(t *testing.T) {
		base := t.TempDir()
		configDir := filepath.Join(base, "etc")
		exeDir := filepath.Join(base, "bin")
		cfg := &config.Config{File: filepath.Join(configDir, "config.yaml")}
		paths := protectedPaths(cfg, filepath.Join(exeDir, "lactssl.exe"))
		for _, want := range []string{config.DataDir, configDir, exeDir} {
			if !slices.Contains(paths, want) {
				t.Fatalf("protectedPaths = %v，缺少 %s", paths, want)
			}
		}
	})

	t.Run("exePath 为空时跳过程序目录", func(t *testing.T) {
		cfg := &config.Config{File: filepath.Join("conf", "config.yaml")}
		withoutExe := protectedPaths(cfg, "")
		withExe := protectedPaths(cfg, filepath.Join(t.TempDir(), "bin", "lactssl.exe"))
		if len(withExe) != len(withoutExe)+1 {
			t.Fatalf("exePath 非空时 protectedPaths = %v，空时 = %v，应只相差程序目录", withExe, withoutExe)
		}
		if slices.Contains(withoutExe, ".") {
			t.Fatalf("protectedPaths = %v，不应包含当前目录", withoutExe)
		}
	})
}

const (
	testDBKeyA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testDBKeyB = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
)

func TestResolveDatabaseCipherKeyEnvPriority(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("LACTSSL_LITE_DB_KEY", testDBKeyA)
	cfg := &config.Config{DBPath: filepath.Join("db", "lactssl.db")}
	key, err := resolveDatabaseCipherKey(cfg)
	if err != nil {
		t.Fatalf("resolveDatabaseCipherKey 失败: %v", err)
	}
	if key != testDBKeyA {
		t.Fatalf("resolveDatabaseCipherKey = %q，期望环境变量密钥 %q", key, testDBKeyA)
	}
}

func TestResolveDatabaseCipherKeyPrefersDatabaseDir(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	t.Setenv("LACTSSL_LITE_DB_KEY", "")

	dbDir := filepath.Join(root, "appdata")
	dataDir := filepath.Join(root, config.DataDir)
	for _, dir := range []string{dbDir, dataDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("创建目录 %s 失败: %v", dir, err)
		}
	}
	writeCipherKey(t, filepath.Join(dbDir, "db.key"), testDBKeyA)
	writeCipherKey(t, filepath.Join(dataDir, "db.key"), testDBKeyB)

	cfg := &config.Config{DBPath: filepath.Join(dbDir, "lactssl.db")}
	key, err := resolveDatabaseCipherKey(cfg)
	if err != nil {
		t.Fatalf("resolveDatabaseCipherKey 失败: %v", err)
	}
	if key != testDBKeyA {
		t.Fatalf("resolveDatabaseCipherKey = %q，应优先使用数据库同目录密钥 %q", key, testDBKeyA)
	}
}

func TestResolveDatabaseCipherKeyPrefersCurrentDir(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	t.Setenv("LACTSSL_LITE_DB_KEY", "")

	writeCipherKey(t, filepath.Join(root, "db.key"), testDBKeyB)
	dataDir := filepath.Join(root, config.DataDir)
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("创建数据目录 %s 失败: %v", dataDir, err)
	}
	writeCipherKey(t, filepath.Join(dataDir, "db.key"), testDBKeyA)

	// database.path 不带目录时 filepath.Dir 为 "."，仍应优先使用当前目录的 db.key。
	cfg := &config.Config{DBPath: "lactssl.db"}
	key, err := resolveDatabaseCipherKey(cfg)
	if err != nil {
		t.Fatalf("resolveDatabaseCipherKey 失败: %v", err)
	}
	if key != testDBKeyB {
		t.Fatalf("resolveDatabaseCipherKey = %q，应优先使用当前目录密钥 %q", key, testDBKeyB)
	}
}

func TestResolveDatabaseCipherKeyCreatesLegacyKey(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	t.Setenv("LACTSSL_LITE_DB_KEY", "")

	cfg := &config.Config{DBPath: filepath.Join("db", "lactssl.db")}
	first, err := resolveDatabaseCipherKey(cfg)
	if err != nil {
		t.Fatalf("resolveDatabaseCipherKey 失败: %v", err)
	}
	legacy := filepath.Join(config.DataDir, "db.key")
	raw, err := os.ReadFile(legacy)
	if err != nil {
		t.Fatalf("未按历史行为生成 %s: %v", legacy, err)
	}
	if strings.TrimSpace(string(raw)) != first {
		t.Fatalf("%s 内容 = %q，期望 %q", legacy, raw, first)
	}
	if _, err := os.Stat(filepath.Join("db", "db.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("数据库目录不应生成 db.key，stat 错误 = %v", err)
	}

	second, err := resolveDatabaseCipherKey(cfg)
	if err != nil {
		t.Fatalf("第二次 resolveDatabaseCipherKey 失败: %v", err)
	}
	if second != first {
		t.Fatalf("第二次生成的密钥 = %q，期望与首次一致 %q", second, first)
	}
}

func writeCipherKey(t *testing.T, path, key string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(key+"\n"), 0o600); err != nil {
		t.Fatalf("写入密钥文件 %s 失败: %v", path, err)
	}
}
