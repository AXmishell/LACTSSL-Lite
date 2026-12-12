package config

import (
	"path/filepath"
	"strings"
	"testing"

	"lactssl/internal/db"
	"lactssl/internal/store"
)

func openRuntimeTestStore(t *testing.T) *store.Store {
	t.Helper()
	conn, err := db.OpenWithOptions(db.Options{
		Path:         filepath.Join(t.TempDir(), "runtime.db"),
		EnsureSchema: true,
		CipherKey:    strings.Repeat("0", 64),
	})
	if err != nil {
		t.Fatalf("打开测试数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return store.New(conn, nil)
}

func TestMigrateLogRetentionDefaults(t *testing.T) {
	st := openRuntimeTestStore(t)
	if err := st.SetSettings(map[string]string{
		keyLogRetentionDays: "7",
		keyLogMaxRows:       "20000",
	}); err != nil {
		t.Fatalf("写入旧保留策略失败: %v", err)
	}
	if err := migrateLogRetentionDefaults(st); err != nil {
		t.Fatalf("迁移日志保留策略失败: %v", err)
	}
	runtime, err := ReadRuntimeSettings(st)
	if err != nil {
		t.Fatalf("读取运行配置失败: %v", err)
	}
	if runtime.LogSystem.RetentionDays != DefaultRuntimeSettings().LogSystem.RetentionDays {
		t.Fatalf("保留天数 = %d", runtime.LogSystem.RetentionDays)
	}
	if runtime.LogSystem.MaxRows != DefaultRuntimeSettings().LogSystem.MaxRows {
		t.Fatalf("最大行数 = %d", runtime.LogSystem.MaxRows)
	}
}

func TestMigrateLogRetentionKeepsCustomValues(t *testing.T) {
	st := openRuntimeTestStore(t)
	if err := st.SetSettings(map[string]string{
		keyLogRetentionDays: "30",
		keyLogMaxRows:       "50000",
	}); err != nil {
		t.Fatalf("写入自定义保留策略失败: %v", err)
	}
	if err := migrateLogRetentionDefaults(st); err != nil {
		t.Fatalf("迁移日志保留策略失败: %v", err)
	}
	runtime, err := ReadRuntimeSettings(st)
	if err != nil {
		t.Fatalf("读取运行配置失败: %v", err)
	}
	if runtime.LogSystem.RetentionDays != 30 || runtime.LogSystem.MaxRows != 50000 {
		t.Fatalf("自定义保留策略被覆盖: %d/%d", runtime.LogSystem.RetentionDays, runtime.LogSystem.MaxRows)
	}
}
