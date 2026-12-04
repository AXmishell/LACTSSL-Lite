package store

import (
	"database/sql"
	"errors"
	"testing"
	"time"

	"lactssl/internal/model"
)

// dnsCleanupTestRecord 构造一条基础清理记录，便于各测试覆盖不同字段。
func dnsCleanupTestRecord(taskID int64, name string) *model.DNSCleanupRecord {
	return &model.DNSCleanupRecord{
		TaskID:        taskID,
		ZotrusOrderID: 22,
		DNSAccountID:  33,
		Domain:        "example.com",
		Name:          name,
		RecordType:    "TXT",
		Value:         "token-value",
		Zone:          "example.com",
		RelativeName:  "_acme-challenge",
		TTL:           120,
		Token:         "token",
		KeyAuth:       "key-auth",
		Reason:        "acme",
	}
}

// TestUpsertDNSCleanupRecord 验证写入、规范化与按任务/订单查询。
func TestUpsertDNSCleanupRecord(t *testing.T) {
	s := newTestStore(t)
	rec := dnsCleanupTestRecord(11, " _ACME-Challenge.Example.COM. ")
	rec.RecordType = " txt "
	rec.Value = " token-value "

	if err := s.UpsertDNSCleanupRecord(rec); err != nil {
		t.Fatalf("写入 DNS 清理记录失败: %v", err)
	}
	if rec.ID <= 0 {
		t.Fatalf("写入后未回填 ID: %+v", rec)
	}
	if rec.CreatedAt.IsZero() || rec.UpdatedAt.IsZero() {
		t.Fatalf("写入后未回填时间戳: %+v", rec)
	}
	if rec.Name != "_acme-challenge.example.com" {
		t.Fatalf("记录名未规范化: %q", rec.Name)
	}
	if rec.RecordType != "TXT" {
		t.Fatalf("记录类型未规范化: %q", rec.RecordType)
	}
	if rec.Value != "token-value" {
		t.Fatalf("记录值未去除空白: %q", rec.Value)
	}
	if rec.State != model.DNSCleanupStateActive || rec.Attempts != 0 || rec.LastError != "" || rec.NextAttemptAt != nil {
		t.Fatalf("新记录初始状态不正确: %+v", rec)
	}

	byTask, err := s.ListDNSCleanupRecordsByTask(11)
	if err != nil {
		t.Fatalf("按任务查询失败: %v", err)
	}
	if len(byTask) != 1 {
		t.Fatalf("按任务查询数量 = %d，期望 1", len(byTask))
	}
	got := byTask[0]
	if got.ID != rec.ID || got.Name != "_acme-challenge.example.com" || got.RecordType != "TXT" ||
		got.Value != "token-value" || got.Zone != "example.com" || got.RelativeName != "_acme-challenge" ||
		got.TTL != 120 || got.Token != "token" || got.KeyAuth != "key-auth" || got.Reason != "acme" {
		t.Fatalf("查询结果与写入不一致: %+v", got)
	}

	byOrder, err := s.ListDNSCleanupRecordsByOrder(22)
	if err != nil {
		t.Fatalf("按订单查询失败: %v", err)
	}
	if len(byOrder) != 1 || byOrder[0].ID != rec.ID {
		t.Fatalf("按订单查询结果不正确: %+v", byOrder)
	}
}

// TestUpsertDNSCleanupRecordResetsState 验证重复写入同一键会重置重试状态且只保留一行。
func TestUpsertDNSCleanupRecordResetsState(t *testing.T) {
	s := newTestStore(t)
	rec := dnsCleanupTestRecord(11, "_acme-challenge.example.com")
	if err := s.UpsertDNSCleanupRecord(rec); err != nil {
		t.Fatalf("首次写入失败: %v", err)
	}
	firstID := rec.ID

	if err := s.MarkDNSCleanupRecordPending(firstID, "boom", time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatalf("标记待删除失败: %v", err)
	}
	list, err := s.ListDNSCleanupRecordsByTask(11)
	if err != nil {
		t.Fatalf("查询失败: %v", err)
	}
	if len(list) != 1 || list[0].State != model.DNSCleanupStatePending ||
		list[0].Attempts != 1 || list[0].LastError != "boom" || list[0].NextAttemptAt == nil {
		t.Fatalf("标记后的状态不正确: %+v", list)
	}

	// 同一复合键再次写入应重置为 active、清空重试信息。
	rec.DNSAccountID = 44
	if err := s.UpsertDNSCleanupRecord(rec); err != nil {
		t.Fatalf("重复写入失败: %v", err)
	}
	list, err = s.ListDNSCleanupRecordsByTask(11)
	if err != nil {
		t.Fatalf("重复写入后查询失败: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("重复写入后记录数 = %d，期望 1", len(list))
	}
	got := list[0]
	if got.ID != rec.ID || got.State != model.DNSCleanupStateActive || got.Attempts != 0 ||
		got.LastError != "" || got.NextAttemptAt != nil || got.DNSAccountID != 44 {
		t.Fatalf("重复写入未重置状态: %+v", got)
	}
}

// TestListPendingDNSCleanupRecords 验证待删除记录只返回已到重试时间的行。
func TestListPendingDNSCleanupRecords(t *testing.T) {
	s := newTestStore(t)
	now := time.Now().UTC()

	due := dnsCleanupTestRecord(11, "_acme-challenge.due.example.com")
	due.ZotrusOrderID = 1
	future := dnsCleanupTestRecord(11, "_acme-challenge.future.example.com")
	future.ZotrusOrderID = 1
	immediate := dnsCleanupTestRecord(11, "_acme-challenge.immediate.example.com")
	immediate.ZotrusOrderID = 1
	active := dnsCleanupTestRecord(11, "_acme-challenge.active.example.com")
	active.ZotrusOrderID = 1
	for _, rec := range []*model.DNSCleanupRecord{due, future, immediate, active} {
		if err := s.UpsertDNSCleanupRecord(rec); err != nil {
			t.Fatalf("写入记录 %s 失败: %v", rec.Name, err)
		}
	}
	if err := s.MarkDNSCleanupRecordPending(due.ID, "", now.Add(-time.Minute)); err != nil {
		t.Fatalf("标记到期记录失败: %v", err)
	}
	if err := s.MarkDNSCleanupRecordPending(future.ID, "", now.Add(time.Hour)); err != nil {
		t.Fatalf("标记未来记录失败: %v", err)
	}
	// 零值时间写入 NULL，表示下一轮立即处理。
	if err := s.MarkDNSCleanupRecordPending(immediate.ID, "", time.Time{}); err != nil {
		t.Fatalf("标记立即处理记录失败: %v", err)
	}

	list, err := s.ListPendingDNSCleanupRecords(now, 10)
	if err != nil {
		t.Fatalf("查询待删除记录失败: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("待删除记录数量 = %d，期望 2: %+v", len(list), list)
	}
	if list[0].ID != due.ID || list[1].ID != immediate.ID {
		t.Fatalf("待删除记录顺序/内容不正确: %+v", list)
	}

	limited, err := s.ListPendingDNSCleanupRecords(now, 1)
	if err != nil {
		t.Fatalf("限制数量查询失败: %v", err)
	}
	if len(limited) != 1 || limited[0].ID != due.ID {
		t.Fatalf("limit 未生效: %+v", limited)
	}

	// active 行未被标记，只应按活动记录查询返回；早于 updated_at 的边界返回空。
	activeList, err := s.ListActiveDNSCleanupRecords(now.Add(time.Minute), 10)
	if err != nil {
		t.Fatalf("查询活动记录失败: %v", err)
	}
	if len(activeList) != 1 || activeList[0].ID != active.ID {
		t.Fatalf("活动记录查询不正确: %+v", activeList)
	}
	oldList, err := s.ListActiveDNSCleanupRecords(now.Add(-time.Hour), 10)
	if err != nil {
		t.Fatalf("查询过期活动记录失败: %v", err)
	}
	if len(oldList) != 0 {
		t.Fatalf("早于边界的活动记录不应返回: %+v", oldList)
	}
}

// TestMarkDNSCleanupRecordPendingByKey 验证按规范化复合键标记待删除。
func TestMarkDNSCleanupRecordPendingByKey(t *testing.T) {
	s := newTestStore(t)
	rec := dnsCleanupTestRecord(11, " _ACME-Challenge.Example.COM. ")
	rec.RecordType = " txt "
	rec.Value = " token-value "
	if err := s.UpsertDNSCleanupRecord(rec); err != nil {
		t.Fatalf("写入记录失败: %v", err)
	}

	next := time.Now().UTC().Add(-time.Minute)
	if err := s.MarkDNSCleanupRecordPendingByKey(11, 22,
		"_acme-challenge.example.com", "TXT", "token-value", "cleanup failed", next); err != nil {
		t.Fatalf("按键标记失败: %v", err)
	}
	list, err := s.ListDNSCleanupRecordsByTask(11)
	if err != nil {
		t.Fatalf("查询失败: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("记录数量 = %d，期望 1", len(list))
	}
	if list[0].State != model.DNSCleanupStatePending || list[0].Attempts != 1 ||
		list[0].LastError != "cleanup failed" || list[0].NextAttemptAt == nil {
		t.Fatalf("按键标记后的状态不正确: %+v", list[0])
	}

	// 再次标记应累加重试次数。
	if err := s.MarkDNSCleanupRecordPendingByKey(11, 22,
		"_ACME-challenge.example.com.", "txt", " token-value ", "again", time.Time{}); err != nil {
		t.Fatalf("再次按键标记失败: %v", err)
	}
	list, err = s.ListDNSCleanupRecordsByTask(11)
	if err != nil {
		t.Fatalf("再次查询失败: %v", err)
	}
	if list[0].Attempts != 2 || list[0].LastError != "again" || list[0].NextAttemptAt != nil {
		t.Fatalf("重试次数或下次时间不正确: %+v", list[0])
	}

	// 不存在的键返回 sql.ErrNoRows。
	err = s.MarkDNSCleanupRecordPendingByKey(11, 22, "missing.example.com", "TXT", "token-value", "x", time.Time{})
	if !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("不存在的键应返回 sql.ErrNoRows，实际: %v", err)
	}
}

// TestDeleteDNSCleanupRecord 验证按键与按 ID 删除。
func TestDeleteDNSCleanupRecord(t *testing.T) {
	s := newTestStore(t)
	first := dnsCleanupTestRecord(11, " _ACME-Challenge.One.Example.COM. ")
	second := dnsCleanupTestRecord(11, "_acme-challenge.two.example.com")
	for _, rec := range []*model.DNSCleanupRecord{first, second} {
		if err := s.UpsertDNSCleanupRecord(rec); err != nil {
			t.Fatalf("写入记录 %s 失败: %v", rec.Name, err)
		}
	}

	// 使用大小写、尾点与空白不同的等价键删除第一条。
	if err := s.DeleteDNSCleanupRecord(11, 22,
		"_acme-challenge.one.example.com.", "txt", " token-value "); err != nil {
		t.Fatalf("按键删除失败: %v", err)
	}
	list, err := s.ListDNSCleanupRecordsByTask(11)
	if err != nil {
		t.Fatalf("删除后查询失败: %v", err)
	}
	if len(list) != 1 || list[0].ID != second.ID {
		t.Fatalf("按键删除结果不正确: %+v", list)
	}

	if err := s.DeleteDNSCleanupRecordByID(second.ID); err != nil {
		t.Fatalf("按 ID 删除失败: %v", err)
	}
	list, err = s.ListDNSCleanupRecordsByTask(11)
	if err != nil {
		t.Fatalf("按 ID 删除后查询失败: %v", err)
	}
	if len(list) != 0 {
		t.Fatalf("按 ID 删除后仍有记录: %+v", list)
	}

	// 重复删除应保持幂等。
	if err := s.DeleteDNSCleanupRecord(11, 22, "_acme-challenge.one.example.com", "TXT", "token-value"); err != nil {
		t.Fatalf("重复按键删除应成功: %v", err)
	}
	if err := s.DeleteDNSCleanupRecordByID(second.ID); err != nil {
		t.Fatalf("重复按 ID 删除应成功: %v", err)
	}
}

// TestQueueDNSCleanupRecordDoesNotCountAttempt 验证明确排队不累加清理失败次数。
func TestQueueDNSCleanupRecordDoesNotCountAttempt(t *testing.T) {
	s := newTestStore(t)
	rec := dnsCleanupTestRecord(11, "_acme-challenge.example.com")
	if err := s.UpsertDNSCleanupRecord(rec); err != nil {
		t.Fatalf("写入记录失败: %v", err)
	}
	next := time.Now().UTC().Add(-time.Minute)
	if err := s.QueueDNSCleanupRecord(rec.ID, next); err != nil {
		t.Fatalf("排队清理失败: %v", err)
	}
	got, err := s.GetDNSCleanupRecordByID(rec.ID)
	if err != nil {
		t.Fatalf("按 ID 查询失败: %v", err)
	}
	if got.State != model.DNSCleanupStatePending || got.Attempts != 0 || got.NextAttemptAt == nil {
		t.Fatalf("排队后的状态不正确: %+v", got)
	}

	if err := s.QueueDNSCleanupRecord(9999, next); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("不存在的记录应返回 sql.ErrNoRows，实际: %v", err)
	}
}

// TestListStaleZotrusOrders 验证只返回创建时间早于边界且仍待验证的订单。
func TestListStaleZotrusOrders(t *testing.T) {
	s := newTestStore(t)
	old := time.Now().UTC().Add(-8 * 24 * time.Hour)
	before := time.Now().UTC().Add(-7 * 24 * time.Hour)

	create := func(taskID int64, status string, stale bool) *model.ZotrusOrder {
		t.Helper()
		order := &model.ZotrusOrder{
			TaskID:  taskID,
			Domains: []string{"example.com"},
			Challenges: []model.ZotrusChallenge{{
				Domain:      "example.com",
				RecordName:  "_acme-challenge.example.com",
				RecordType:  "TXT",
				RecordValue: "value",
			}},
			Status: status,
		}
		if err := s.CreateZotrusOrder(order); err != nil {
			t.Fatalf("创建零信订单失败: %v", err)
		}
		if stale {
			if _, err := s.DB.Exec(`UPDATE zotrus_orders SET created_at=? WHERE id=?`, old, order.ID); err != nil {
				t.Fatalf("回写订单创建时间失败: %v", err)
			}
		}
		return order
	}

	stalePending := create(1, model.ZotrusOrderPending, true)
	staleVerifying := create(2, model.ZotrusOrderVerifying, true)
	create(3, model.ZotrusOrderIssued, true)
	create(4, model.ZotrusOrderFailed, true)
	create(5, model.ZotrusOrderPending, false)

	list, err := s.ListStaleZotrusOrders(before, 10)
	if err != nil {
		t.Fatalf("查询过期零信订单失败: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("过期订单数量 = %d，期望 2: %+v", len(list), list)
	}
	if list[0].ID != stalePending.ID || list[1].ID != staleVerifying.ID {
		t.Fatalf("过期订单顺序/内容不正确: %+v", list)
	}
	if list[0].TaskID != 1 || list[0].Status != model.ZotrusOrderPending ||
		len(list[0].Domains) != 1 || list[0].Domains[0] != "example.com" ||
		len(list[0].Challenges) != 1 ||
		list[0].Challenges[0].RecordName != "_acme-challenge.example.com" ||
		list[0].Challenges[0].RecordValue != "value" {
		t.Fatalf("过期订单字段解析不正确: %+v", list[0])
	}

	limited, err := s.ListStaleZotrusOrders(before, 1)
	if err != nil {
		t.Fatalf("限制数量查询失败: %v", err)
	}
	if len(limited) != 1 || limited[0].ID != stalePending.ID {
		t.Fatalf("limit 未生效: %+v", limited)
	}
}
