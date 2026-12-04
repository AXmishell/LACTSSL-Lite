package db

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// testCipherKey 是固定的 64 位十六进制测试密钥。
const testCipherKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

// TestOpenWithOptionsCreatesEncryptedDatabase 验证打开全新库时建表，
// 并确认落盘文件确实经过 SQLCipher 加密。
func TestOpenWithOptionsCreatesEncryptedDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	conn, err := OpenWithOptions(Options{Path: path, EnsureSchema: true, CipherKey: testCipherKey})
	if err != nil {
		t.Fatalf("打开加密数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	var name string
	if err := conn.QueryRow(
		`SELECT name FROM sqlite_master WHERE type='table' AND name='logs'`,
	).Scan(&name); err != nil {
		t.Fatalf("未创建 logs 表: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("关闭数据库失败: %v", err)
	}

	encrypted, err := IsSQLCipherFile(path)
	if err != nil {
		t.Fatalf("检测加密文件失败: %v", err)
	}
	if !encrypted {
		t.Fatalf("新建数据库不是 SQLCipher 加密格式")
	}

	// 用同一密钥重新打开应成功，错误密钥应返回 ErrSQLCipherWrongKey。
	reopened, err := OpenWithOptions(Options{Path: path, CipherKey: testCipherKey})
	if err != nil {
		t.Fatalf("用正确密钥重新打开失败: %v", err)
	}
	_ = reopened.Close()

	wrongKey := "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	if _, err := OpenWithOptions(Options{Path: path, CipherKey: wrongKey}); !errors.Is(err, ErrSQLCipherWrongKey) {
		t.Fatalf("错误密钥返回 %v，期望 ErrSQLCipherWrongKey", err)
	}
}

// TestOpenWithOptionsRequiresCipherKey 验证缺失密钥时不会回退到明文库。
func TestOpenWithOptionsRequiresCipherKey(t *testing.T) {
	_, err := OpenWithOptions(Options{Path: filepath.Join(t.TempDir(), "test.db"), EnsureSchema: true})
	if !errors.Is(err, ErrCipherKeyRequired) {
		t.Fatalf("缺失密钥返回 %v，期望 ErrCipherKeyRequired", err)
	}
}

// TestOpenWithOptionsRejectsPlaintextDatabase 验证已存在的明文库被明确拒绝，
// 而不是尝试迁移或直接读取。
func TestOpenWithOptionsRejectsPlaintextDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plain.db")
	raw := append([]byte("SQLite format 3\x00"), make([]byte, 4088)...)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("写入明文库失败: %v", err)
	}
	_, err := OpenWithOptions(Options{Path: path, EnsureSchema: true, CipherKey: testCipherKey})
	if err == nil {
		t.Fatalf("明文数据库被接受，期望返回错误")
	}
	if !strings.Contains(err.Error(), "明文") {
		t.Fatalf("错误信息 %q 未提示明文数据库不受支持", err)
	}
}

// TestLoadOrCreateKey 验证密钥文件首次生成、后续复用且格式合法。
func TestLoadOrCreateKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "db.key")
	key, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatalf("创建密钥文件失败: %v", err)
	}
	if !IsSQLCipherKey(key) {
		t.Fatalf("生成的密钥不是合法格式: %q", key)
	}
	again, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatalf("读取已有密钥文件失败: %v", err)
	}
	if again != key {
		t.Fatalf("重复读取的密钥不一致: %q != %q", again, key)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("读取密钥文件信息失败: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("密钥文件权限 = %o，期望 600", perm)
		}
	}
}

// TestLoadOrCreateKeyRejectsInvalidFile 验证损坏的密钥文件不会被静默覆盖。
func TestLoadOrCreateKeyRejectsInvalidFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db.key")
	if err := os.WriteFile(path, []byte("not-a-key"), 0o600); err != nil {
		t.Fatalf("写入无效密钥文件失败: %v", err)
	}
	if _, err := LoadOrCreateKey(path); err == nil {
		t.Fatalf("无效密钥文件被接受，期望返回错误")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取密钥文件失败: %v", err)
	}
	if string(raw) != "not-a-key" {
		t.Fatalf("无效密钥文件被改写: %q", raw)
	}
}
