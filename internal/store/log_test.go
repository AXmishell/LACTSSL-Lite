package store

import (
	"path/filepath"
	"testing"
	"time"

	"lactssl/internal/db"
	"lactssl/internal/model"
)

// newTestStore 使用临时加密数据库构造 Store，避免测试之间互相影响。
func newTestStore(t *testing.T) *Store {
	t.Helper()
	conn, err := db.OpenWithOptions(db.Options{
		Path:         filepath.Join(t.TempDir(), "test.db"),
		EnsureSchema: true,
		CipherKey:    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
	})
	if err != nil {
		t.Fatalf("打开测试数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return New(conn, nil)
}

func countLogs(t *testing.T, s *Store, category string) int64 {
	t.Helper()
	_, total, err := s.ListLogsFiltered(LogFilter{Category: category}, 100, 0)
	if err != nil {
		t.Fatalf("查询 %s 日志失败: %v", category, err)
	}
	return total
}

// TestLogCategoryIsolation 验证操作日志与系统日志各自查询、各自清空。
func TestLogCategoryIsolation(t *testing.T) {
	s := newTestStore(t)

	if err := s.AddLogEvent(model.LogEntry{
		Category: model.LogCategoryOperation,
		Source:   "task",
		Level:    "info",
		Message:  "operation",
	}); err != nil {
		t.Fatalf("写入操作日志失败: %v", err)
	}
	if err := s.AddSystemLogs([]model.SystemLogEntry{{
		Level:     "info",
		Component: "app",
		Message:   "runtime",
	}}); err != nil {
		t.Fatalf("写入系统日志失败: %v", err)
	}

	if got := countLogs(t, s, model.LogCategoryOperation); got != 1 {
		t.Fatalf("操作日志数量 = %d，期望 1", got)
	}
	if got := countLogs(t, s, model.LogCategoryRuntime); got != 1 {
		t.Fatalf("系统日志数量 = %d，期望 1", got)
	}

	if _, err := s.ClearOperationLogs(); err != nil {
		t.Fatalf("清空操作日志失败: %v", err)
	}
	if got := countLogs(t, s, model.LogCategoryOperation); got != 0 {
		t.Fatalf("清空操作日志后数量 = %d，期望 0", got)
	}
	if got := countLogs(t, s, model.LogCategoryRuntime); got != 1 {
		t.Fatalf("清空操作日志影响了系统日志，数量 = %d，期望 1", got)
	}

	if err := s.AddLogEvent(model.LogEntry{
		Category: model.LogCategoryOperation,
		Source:   "task",
		Level:    "info",
		Message:  "operation again",
	}); err != nil {
		t.Fatalf("再次写入操作日志失败: %v", err)
	}
	if _, err := s.ClearSystemLogs(); err != nil {
		t.Fatalf("清空系统日志失败: %v", err)
	}
	if got := countLogs(t, s, model.LogCategoryRuntime); got != 0 {
		t.Fatalf("清空系统日志后数量 = %d，期望 0", got)
	}
	if got := countLogs(t, s, model.LogCategoryOperation); got != 1 {
		t.Fatalf("清空系统日志影响了操作日志，数量 = %d，期望 1", got)
	}
}

// TestListLogsFilteredRequiresCategory 验证空 category 不再被静默当成操作日志。
func TestListLogsFilteredRequiresCategory(t *testing.T) {
	s := newTestStore(t)
	if _, _, err := s.ListLogsFiltered(LogFilter{}, 10, 0); err == nil {
		t.Fatal("空 category 查询应返回错误")
	}
	if _, err := s.ExportLogs(LogFilter{}, 0, 0, 10); err == nil {
		t.Fatal("空 category 导出应返回错误")
	}
}

// TestLogLevelNormalization 验证写入边界的级别归一化。
func TestLogLevelNormalization(t *testing.T) {
	s := newTestStore(t)

	if err := s.AddLogEvent(model.LogEntry{
		Category: model.LogCategoryOperation,
		Source:   "task",
		Level:    "warn",
		Message:  "operation warn",
	}); err != nil {
		t.Fatalf("写入操作日志失败: %v", err)
	}
	list, total, err := s.ListLogsFiltered(LogFilter{
		Category: model.LogCategoryOperation,
		Level:    "warning",
	}, 10, 0)
	if err != nil {
		t.Fatalf("按 warning 查询操作日志失败: %v", err)
	}
	if total != 1 || len(list) != 1 || list[0].Level != "warning" {
		t.Fatalf("操作日志级别未归一化为 warning: total=%d list=%+v", total, list)
	}

	if err := s.AddSystemLogs([]model.SystemLogEntry{{
		Level:     "warning",
		Component: "app",
		Message:   "runtime warning",
	}}); err != nil {
		t.Fatalf("写入系统日志失败: %v", err)
	}
	list, total, err = s.ListLogsFiltered(LogFilter{
		Category: model.LogCategoryRuntime,
		Level:    "warn",
	}, 10, 0)
	if err != nil {
		t.Fatalf("按 warn 查询系统日志失败: %v", err)
	}
	if total != 1 || len(list) != 1 || list[0].Level != "warn" {
		t.Fatalf("系统日志级别未归一化为 warn: total=%d list=%+v", total, list)
	}
	// 旧页面用 warning 作为筛选参数时，也应能查到归一化后的 warn。
	systemList, systemTotal, err := s.ListSystemLogs(SystemLogFilter{Level: "warning"}, 10, 0)
	if err != nil {
		t.Fatalf("系统日志页面按 warning 查询失败: %v", err)
	}
	if systemTotal != 1 || len(systemList) != 1 || systemList[0].Level != "warn" {
		t.Fatalf("系统日志筛选未归一化: total=%d list=%+v", systemTotal, systemList)
	}
}

// TestClearWatermarkOperation 验证清空操作日志后的水位只丢弃严格更早的记录。
func TestClearWatermarkOperation(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.ClearOperationLogs(); err != nil {
		t.Fatalf("清空操作日志失败: %v", err)
	}
	clearedAt := s.logClearedAt[model.LogCategoryOperation]
	if clearedAt.IsZero() {
		t.Fatal("清空操作日志后未记录水位")
	}

	write := func(message string, createdAt time.Time) {
		t.Helper()
		if err := s.AddLogEvent(model.LogEntry{
			Category:  model.LogCategoryOperation,
			Source:    "task",
			Level:     "info",
			Message:   message,
			CreatedAt: createdAt,
		}); err != nil {
			t.Fatalf("写入操作日志 %s 失败: %v", message, err)
		}
	}
	write("before clear", clearedAt.Add(-time.Hour))
	write("at clear", clearedAt)
	write("after clear", clearedAt.Add(time.Hour))

	list, total, err := s.ListLogsFiltered(LogFilter{Category: model.LogCategoryOperation}, 10, 0)
	if err != nil {
		t.Fatalf("查询操作日志失败: %v", err)
	}
	if total != 2 {
		t.Fatalf("清空水位后操作日志数量 = %d，期望 2（等于与晚于水位）", total)
	}
	messages := map[string]bool{}
	for _, entry := range list {
		messages[entry.Message] = true
	}
	if messages["before clear"] {
		t.Fatal("早于清空水位的操作日志不应写入")
	}
	if !messages["at clear"] || !messages["after clear"] {
		t.Fatalf("等于或晚于清空水位的操作日志应保留: %v", messages)
	}
}

// TestClearWatermarkRuntime 验证清空系统日志后的水位。
func TestClearWatermarkRuntime(t *testing.T) {
	s := newTestStore(t)
	if _, err := s.ClearSystemLogs(); err != nil {
		t.Fatalf("清空系统日志失败: %v", err)
	}
	clearedAt := s.logClearedAt[model.LogCategoryRuntime]
	if clearedAt.IsZero() {
		t.Fatal("清空系统日志后未记录水位")
	}

	if err := s.AddSystemLogs([]model.SystemLogEntry{
		{Level: "info", Component: "app", Message: "before clear", CreatedAt: clearedAt.Add(-time.Hour)},
		{Level: "info", Component: "app", Message: "at clear", CreatedAt: clearedAt},
		{Level: "info", Component: "app", Message: "after clear", CreatedAt: clearedAt.Add(time.Hour)},
	}); err != nil {
		t.Fatalf("批量写入系统日志失败: %v", err)
	}

	list, total, err := s.ListSystemLogs(SystemLogFilter{}, 10, 0)
	if err != nil {
		t.Fatalf("查询系统日志失败: %v", err)
	}
	if total != 2 {
		t.Fatalf("清空水位后系统日志数量 = %d，期望 2（等于与晚于水位）", total)
	}
	messages := map[string]bool{}
	for _, entry := range list {
		messages[entry.Message] = true
	}
	if messages["before clear"] {
		t.Fatal("早于清空水位的系统日志不应写入")
	}
	if !messages["at clear"] || !messages["after clear"] {
		t.Fatalf("等于或晚于清空水位的系统日志应保留: %v", messages)
	}
}

// TestCleanupSystemLogs 验证保留天数与最大行数策略，且不影响操作日志。
func TestCleanupSystemLogs(t *testing.T) {
	s := newTestStore(t)
	now := time.Now().UTC()

	if err := s.AddSystemLogs([]model.SystemLogEntry{
		{Level: "info", Component: "app", Message: "old-1", CreatedAt: now.AddDate(0, 0, -30)},
		{Level: "info", Component: "app", Message: "old-2", CreatedAt: now.AddDate(0, 0, -20)},
		{Level: "info", Component: "app", Message: "old-3", CreatedAt: now.AddDate(0, 0, -10)},
		{Level: "info", Component: "app", Message: "new-1", CreatedAt: now.Add(-time.Minute)},
		{Level: "info", Component: "app", Message: "new-2", CreatedAt: now},
	}); err != nil {
		t.Fatalf("写入系统日志失败: %v", err)
	}
	if err := s.AddLogEvent(model.LogEntry{
		Category:  model.LogCategoryOperation,
		Source:    "task",
		Level:     "info",
		Message:   "operation old",
		CreatedAt: now.AddDate(0, 0, -30),
	}); err != nil {
		t.Fatalf("写入操作日志失败: %v", err)
	}

	s.SystemLogRetentionDays = 7
	s.SystemLogMaxRows = 0
	if err := s.CleanupSystemLogs(); err != nil {
		t.Fatalf("按保留天数清理失败: %v", err)
	}
	if got := countLogs(t, s, model.LogCategoryRuntime); got != 2 {
		t.Fatalf("保留天数清理后系统日志数量 = %d，期望 2", got)
	}
	if got := countLogs(t, s, model.LogCategoryOperation); got != 1 {
		t.Fatalf("保留天数清理影响了操作日志，数量 = %d，期望 1", got)
	}

	s.SystemLogRetentionDays = 0
	s.SystemLogMaxRows = 1
	if err := s.CleanupSystemLogs(); err != nil {
		t.Fatalf("按最大行数清理失败: %v", err)
	}
	list, total, err := s.ListSystemLogs(SystemLogFilter{}, 10, 0)
	if err != nil {
		t.Fatalf("查询系统日志失败: %v", err)
	}
	if total != 1 || len(list) != 1 {
		t.Fatalf("最大行数清理后系统日志数量 = %d，期望 1", total)
	}
	if list[0].Message != "new-2" {
		t.Fatalf("最大行数清理应保留最新记录，实际保留 %q", list[0].Message)
	}
}

// TestMaxLogIDCategory 验证导出快照上界按分类隔离。
func TestMaxLogIDCategory(t *testing.T) {
	s := newTestStore(t)

	writeOperation := func(message string) int64 {
		t.Helper()
		before, err := s.MaxLogID(model.LogCategoryOperation)
		if err != nil {
			t.Fatalf("查询操作日志最大 ID 失败: %v", err)
		}
		if err := s.AddLogEvent(model.LogEntry{
			Category: model.LogCategoryOperation,
			Source:   "task",
			Level:    "info",
			Message:  message,
		}); err != nil {
			t.Fatalf("写入操作日志失败: %v", err)
		}
		after, err := s.MaxLogID(model.LogCategoryOperation)
		if err != nil {
			t.Fatalf("查询操作日志最大 ID 失败: %v", err)
		}
		if after <= before {
			t.Fatalf("操作日志最大 ID 未增长: before=%d after=%d", before, after)
		}
		return after
	}

	writeOperation("operation-1")
	if err := s.AddSystemLogs([]model.SystemLogEntry{{
		Level: "info", Component: "app", Message: "runtime-1",
	}}); err != nil {
		t.Fatalf("写入系统日志失败: %v", err)
	}
	operationMax := writeOperation("operation-2")

	runtimeMax, err := s.MaxLogID(model.LogCategoryRuntime)
	if err != nil {
		t.Fatalf("查询系统日志最大 ID 失败: %v", err)
	}
	if operationMax == runtimeMax {
		t.Fatalf("两类日志最大 ID 不应相同: %d", operationMax)
	}
	gotOperation, err := s.MaxLogID(model.LogCategoryOperation)
	if err != nil {
		t.Fatalf("查询操作日志最大 ID 失败: %v", err)
	}
	if gotOperation != operationMax {
		t.Fatalf("操作日志最大 ID = %d，期望 %d", gotOperation, operationMax)
	}
	gotRuntime, err := s.MaxSystemLogID()
	if err != nil {
		t.Fatalf("查询系统日志最大 ID 失败: %v", err)
	}
	if gotRuntime != runtimeMax {
		t.Fatalf("系统日志最大 ID = %d，期望 %d", gotRuntime, runtimeMax)
	}

	if _, err := s.MaxLogID("unknown"); err == nil {
		t.Fatal("非法分类应返回错误")
	}
	if _, err := s.LogBoundaryID("unknown", 10); err == nil {
		t.Fatal("LogBoundaryID 非法分类应返回错误")
	}
}

// TestAddLogEventRejectsInvalidCategory 验证写入入口的 category 校验。
func TestAddLogEventRejectsInvalidCategory(t *testing.T) {
	s := newTestStore(t)
	if err := s.AddLogEvent(model.LogEntry{
		Category: "unknown",
		Source:   "task",
		Level:    "info",
		Message:  "invalid",
	}); err == nil {
		t.Fatal("非法 category 写入应返回错误")
	}
	if got := countLogs(t, s, model.LogCategoryOperation); got != 0 {
		t.Fatalf("非法写入后操作日志数量 = %d，期望 0", got)
	}

	// 空 category 仍保持内部兼容，默认写入操作日志。
	if err := s.AddLogEvent(model.LogEntry{
		Source:  "task",
		Level:   "info",
		Message: "default category",
	}); err != nil {
		t.Fatalf("空 category 写入失败: %v", err)
	}
	if got := countLogs(t, s, model.LogCategoryOperation); got != 1 {
		t.Fatalf("空 category 应写入操作日志，数量 = %d，期望 1", got)
	}
}
