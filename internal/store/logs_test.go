package store

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lactssl/internal/db"
	"lactssl/internal/i18n"
	"lactssl/internal/model"
)

func openLogTestStore(t *testing.T) *Store {
	t.Helper()
	conn, err := db.OpenWithOptions(db.Options{
		Path:         filepath.Join(t.TempDir(), "logs.db"),
		EnsureSchema: true,
		CipherKey:    strings.Repeat("0", 64),
	})
	if err != nil {
		t.Fatalf("打开测试数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return New(conn, nil)
}

func listByKind(t *testing.T, st *Store, category, kind string) []model.LogEntry {
	t.Helper()
	list, _, err := st.ListLogsFiltered(LogFilter{Category: category, Kind: kind}, 50, 0)
	if err != nil {
		t.Fatalf("查询日志失败: %v", err)
	}
	return list
}

func TestLogClassificationAndTaskTimeline(t *testing.T) {
	st := openLogTestStore(t)
	if err := st.AddOperationLog(OperationLogInput{
		ActorType: "user",
		ActorID:   7,
		Source:    "task",
		RefID:     42,
		Level:     "info",
		Key:       "log.task.run_requested",
		Params:    map[string]any{"name": "demo"},
		IP:        "192.0.2.10",
		TraceID:   "trace-1",
	}); err != nil {
		t.Fatalf("写入操作日志失败: %v", err)
	}
	st.AddExecutionLogKey("task", 42, "success", "log.task.issued", map[string]any{"time": "2026-12-12"})
	if err := st.AddSystemLogs([]model.SystemLogEntry{{
		Level:     "info",
		Component: "app",
		Message:   "service started",
		CreatedAt: time.Now().UTC(),
	}}); err != nil {
		t.Fatalf("写入进程日志失败: %v", err)
	}

	operations := listByKind(t, st, model.LogCategoryOperation, "")
	if len(operations) != 1 {
		t.Fatalf("操作日志条数 = %d, want 1", len(operations))
	}
	if operations[0].ActorID != 7 || operations[0].TraceID != "trace-1" || operations[0].IP != "192.0.2.10" {
		t.Fatalf("操作日志身份字段不完整: %+v", operations[0])
	}

	executions := listByKind(t, st, model.LogCategoryRuntime, model.LogKindExecution)
	if len(executions) != 1 {
		t.Fatalf("执行日志条数 = %d, want 1", len(executions))
	}
	if executions[0].Level != "success" {
		t.Fatalf("执行日志级别 = %q, want success", executions[0].Level)
	}
	if executions[0].Action != "log.task.issued" || executions[0].Result != "success" {
		t.Fatalf("执行日志动作/结果 = %q/%q", executions[0].Action, executions[0].Result)
	}
	if !strings.Contains(executions[0].Fields, `"time"`) {
		t.Fatalf("执行日志结构化字段缺失: %q", executions[0].Fields)
	}

	processes := listByKind(t, st, model.LogCategoryRuntime, model.LogKindProcess)
	if len(processes) != 1 || processes[0].Source != "app" {
		t.Fatalf("进程日志不符合预期: %+v", processes)
	}

	timeline, err := st.ListLogsByRef("task", 42, 20)
	if err != nil {
		t.Fatalf("查询任务时间线失败: %v", err)
	}
	if len(timeline) != 2 {
		t.Fatalf("任务时间线条数 = %d, want 2", len(timeline))
	}

	deleted, err := st.DeleteTaskLogs(42)
	if err != nil {
		t.Fatalf("清理任务执行日志失败: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("清理条数 = %d, want 1", deleted)
	}
	if got := listByKind(t, st, model.LogCategoryOperation, ""); len(got) != 1 {
		t.Fatalf("操作日志被误删, 剩余 %d 条", len(got))
	}
	if got := listByKind(t, st, model.LogCategoryRuntime, model.LogKindProcess); len(got) != 1 {
		t.Fatalf("进程日志被误删, 剩余 %d 条", len(got))
	}
}

func TestClearNotifyLogsRemovesOnlyNotifyExecutionLogs(t *testing.T) {
	st := openLogTestStore(t)
	st.AddExecutionLogKey("notify", 0, "info", "log.notify.sent", map[string]any{"subject": "demo"})
	st.AddExecutionLogKey("notify", 5, "error", "log.notify.channel_failed", nil)
	st.AddExecutionLogKey("task", 1, "info", "log.task.started", nil)
	if err := st.AddSystemLogs([]model.SystemLogEntry{{
		Level:     "info",
		Component: "notify",
		Message:   "notify process",
		CreatedAt: time.Now().UTC(),
	}}); err != nil {
		t.Fatalf("写入进程日志失败: %v", err)
	}

	deleted, err := st.ClearNotifyLogs()
	if err != nil {
		t.Fatalf("清空通知日志失败: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("清空条数 = %d, want 2", deleted)
	}
	executions := listByKind(t, st, model.LogCategoryRuntime, model.LogKindExecution)
	if len(executions) != 1 || executions[0].Source != "task" {
		t.Fatalf("其它执行记录被误删: %+v", executions)
	}
	processes := listByKind(t, st, model.LogCategoryRuntime, model.LogKindProcess)
	if len(processes) != 1 || processes[0].Source != "notify" {
		t.Fatalf("进程日志被误删: %+v", processes)
	}
}

func TestOperationLogResolvesActorEmail(t *testing.T) {
	st := openLogTestStore(t)
	user, err := st.CreateUser("admin@example.com", "hash")
	if err != nil {
		t.Fatalf("创建测试账户失败: %v", err)
	}
	if err := st.AddOperationLog(OperationLogInput{
		ActorType: "user",
		ActorID:   user.ID,
		Source:    "auth",
		Level:     "info",
		Key:       "log.auth.unlock_success",
	}); err != nil {
		t.Fatalf("写入操作日志失败: %v", err)
	}
	if err := st.AddOperationLog(OperationLogInput{
		ActorType: "user",
		Source:    "auth",
		Level:     "warning",
		Key:       "log.auth.login_failed",
	}); err != nil {
		t.Fatalf("写入匿名操作日志失败: %v", err)
	}

	list, _, err := st.ListLogsFiltered(LogFilter{Category: model.LogCategoryOperation}, 10, 0)
	if err != nil {
		t.Fatalf("查询操作日志失败: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("操作日志条数 = %d, want 2", len(list))
	}
	found := false
	for _, entry := range list {
		if entry.ActorID == user.ID {
			found = true
			if entry.ActorLabel != user.Email {
				t.Fatalf("操作者邮箱 = %q, want %q", entry.ActorLabel, user.Email)
			}
		}
		if entry.ActorID == 0 && entry.ActorLabel != "" {
			t.Fatalf("匿名操作日志不应关联邮箱: %q", entry.ActorLabel)
		}
	}
	if !found {
		t.Fatal("未找到带账户的日志")
	}
}

func TestMigrateExecutionLogs(t *testing.T) {
	st := openLogTestStore(t)
	legacy := []struct {
		key string
		ref int64
	}{
		{"log.task.started", 1},
		{"log.task.created", 1},
	}
	for _, item := range legacy {
		if err := st.AddLogEvent(model.LogEntry{
			Category:  model.LogCategoryOperation,
			Source:    "task",
			RefID:     item.ref,
			Level:     "info",
			Message:   i18n.Encode(item.key, nil),
			CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("写入历史日志失败: %v", err)
		}
	}
	if err := st.AddOperationLog(OperationLogInput{
		ActorType: "user",
		ActorID:   1,
		Source:    "task",
		RefID:     1,
		Level:     "info",
		Key:       "log.task.run_requested",
	}); err != nil {
		t.Fatalf("写入新操作日志失败: %v", err)
	}

	moved, err := st.MigrateExecutionLogs()
	if err != nil {
		t.Fatalf("迁移执行日志失败: %v", err)
	}
	if moved != 1 {
		t.Fatalf("迁移条数 = %d, want 1", moved)
	}
	executions := listByKind(t, st, model.LogCategoryRuntime, model.LogKindExecution)
	if len(executions) != 1 || executions[0].Message == "" {
		t.Fatalf("执行日志迁移结果不符合预期: %+v", executions)
	}
	if got := listByKind(t, st, model.LogCategoryOperation, ""); len(got) != 2 {
		t.Fatalf("操作日志保留条数 = %d, want 2", len(got))
	}

	moved, err = st.MigrateExecutionLogs()
	if err != nil {
		t.Fatalf("重复迁移失败: %v", err)
	}
	if moved != 0 {
		t.Fatalf("重复迁移条数 = %d, want 0", moved)
	}
}

func TestCleanupLogsAppliesRetentionToAllKinds(t *testing.T) {
	st := openLogTestStore(t)
	st.LogRetentionDays = 1
	old := time.Now().UTC().Add(-48 * time.Hour)
	if err := st.AddLogEvent(model.LogEntry{
		Category:  model.LogCategoryRuntime,
		Kind:      model.LogKindExecution,
		Source:    "task",
		RefType:   "task",
		RefID:     1,
		Level:     "info",
		Message:   "old execution",
		CreatedAt: old,
	}); err != nil {
		t.Fatalf("写入旧执行日志失败: %v", err)
	}
	if err := st.AddLogEvent(model.LogEntry{
		Category:  model.LogCategoryOperation,
		Source:    "task",
		RefID:     1,
		Level:     "info",
		Message:   "old operation",
		CreatedAt: old,
	}); err != nil {
		t.Fatalf("写入旧操作日志失败: %v", err)
	}
	if err := st.AddSystemLogs([]model.SystemLogEntry{{
		Level:     "info",
		Component: "app",
		Message:   "old process",
		CreatedAt: old,
	}}); err != nil {
		t.Fatalf("写入旧进程日志失败: %v", err)
	}

	if err := st.CleanupLogs(); err != nil {
		t.Fatalf("清理日志失败: %v", err)
	}
	for _, bucket := range []struct {
		category string
		kind     string
	}{
		{model.LogCategoryOperation, ""},
		{model.LogCategoryRuntime, model.LogKindExecution},
		{model.LogCategoryRuntime, model.LogKindProcess},
	} {
		if got := listByKind(t, st, bucket.category, bucket.kind); len(got) != 0 {
			t.Fatalf("过期日志未清理: category=%s kind=%s, %d 条", bucket.category, bucket.kind, len(got))
		}
	}
}

func TestCleanupLogsCapsEachKind(t *testing.T) {
	st := openLogTestStore(t)
	st.LogRetentionDays = 0
	st.LogMaxRows = 2
	for index := 0; index < 3; index++ {
		st.AddExecutionLogKey("task", int64(index+1), "info", "log.task.started", nil)
	}
	for index := 0; index < 3; index++ {
		if err := st.AddLogEvent(model.LogEntry{
			Category:  model.LogCategoryOperation,
			Source:    "task",
			RefID:     int64(index + 1),
			Level:     "info",
			Message:   "operation",
			CreatedAt: time.Now().UTC(),
		}); err != nil {
			t.Fatalf("写入操作日志失败: %v", err)
		}
	}
	for index := 0; index < 3; index++ {
		if err := st.AddSystemLogs([]model.SystemLogEntry{{
			Level:     "info",
			Component: "app",
			Message:   "process",
			CreatedAt: time.Now().UTC(),
		}}); err != nil {
			t.Fatalf("写入进程日志失败: %v", err)
		}
	}

	if err := st.CleanupLogs(); err != nil {
		t.Fatalf("按行数清理日志失败: %v", err)
	}
	if got := listByKind(t, st, model.LogCategoryOperation, ""); len(got) != 2 {
		t.Fatalf("操作日志保留条数 = %d, want 2", len(got))
	}
	if got := listByKind(t, st, model.LogCategoryRuntime, model.LogKindExecution); len(got) != 2 {
		t.Fatalf("执行日志保留条数 = %d, want 2", len(got))
	}
	if got := listByKind(t, st, model.LogCategoryRuntime, model.LogKindProcess); len(got) != 2 {
		t.Fatalf("进程日志保留条数 = %d, want 2", len(got))
	}
}
