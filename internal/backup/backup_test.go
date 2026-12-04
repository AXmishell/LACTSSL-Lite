package backup

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lactssl/internal/db"
)

const backupTestKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

// TestExportStageApplyEncryptedBackup 验证备份包携带 db.key，且新实例在没有
// 当前密钥的情况下也能通过 Stage/ApplyDatabase 恢复并打开加密数据库。
func TestExportStageApplyEncryptedBackup(t *testing.T) {
	root := t.TempDir()
	dbPath := filepath.Join(root, "source.db")
	conn, err := db.OpenWithOptions(db.Options{Path: dbPath, EnsureSchema: true, CipherKey: backupTestKey})
	if err != nil {
		t.Fatalf("创建源数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	m := New(conn, dbPath, "", "test", backupTestKey)
	archive, _, cleanup, err := m.Export("")
	if err != nil {
		t.Fatalf("导出备份失败: %v", err)
	}
	defer cleanup()

	// 归档中必须包含 db.key，且内容与当前密钥一致。
	reader, err := zip.OpenReader(archive)
	if err != nil {
		t.Fatalf("打开备份包失败: %v", err)
	}
	foundKey := false
	for _, entry := range reader.File {
		if entry.Name != KeyName {
			continue
		}
		foundKey = true
		file, err := entry.Open()
		if err != nil {
			t.Fatalf("读取备份密钥失败: %v", err)
		}
		raw, err := io.ReadAll(file)
		_ = file.Close()
		if err != nil {
			t.Fatalf("读取备份密钥内容失败: %v", err)
		}
		if strings.TrimSpace(string(raw)) != backupTestKey {
			t.Fatalf("备份中的密钥 = %q，期望 %q", raw, backupTestKey)
		}
	}
	_ = reader.Close()
	if !foundKey {
		t.Fatalf("备份包中缺少 %s", KeyName)
	}

	// 模拟全新实例：使用另一个空工作目录（config.DataDir 为相对路径 data）。
	t.Chdir(t.TempDir())
	source, err := os.Open(archive)
	if err != nil {
		t.Fatalf("打开上传文件失败: %v", err)
	}
	defer source.Close()

	restore := New(nil, "", "", "test")
	if err := restore.Stage(source, "", ""); err != nil {
		t.Fatalf("校验并暂存备份失败: %v", err)
	}
	pending := PendingDir()
	keyRaw, err := os.ReadFile(filepath.Join(pending, KeyName))
	if err != nil {
		t.Fatalf("待恢复目录缺少密钥文件: %v", err)
	}
	if strings.TrimSpace(string(keyRaw)) != backupTestKey {
		t.Fatalf("待恢复密钥 = %q，期望 %q", keyRaw, backupTestKey)
	}

	target := filepath.Join(t.TempDir(), "appdata", "lactssl.db")
	if err := ApplyDatabase(target, filepath.Join(pending, DatabaseName)); err != nil {
		t.Fatalf("应用恢复数据库失败: %v", err)
	}
	installed, err := os.ReadFile(filepath.Join(filepath.Dir(target), KeyName))
	if err != nil {
		t.Fatalf("恢复后未安装密钥文件: %v", err)
	}
	restored, err := db.OpenWithOptions(db.Options{
		Path:         target,
		CipherKey:    strings.TrimSpace(string(installed)),
		EnsureSchema: true,
	})
	if err != nil {
		t.Fatalf("用恢复的密钥打开数据库失败: %v", err)
	}
	defer restored.Close()

	var name string
	if err := restored.QueryRow(
		`SELECT name FROM sqlite_master WHERE type='table' AND name='logs'`,
	).Scan(&name); err != nil {
		t.Fatalf("恢复后的数据库缺少 logs 表: %v", err)
	}
}
