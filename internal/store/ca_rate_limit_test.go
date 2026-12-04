package store

import (
	"testing"

	"lactssl/internal/model"
)

func TestCARateLimitCRUD(t *testing.T) {
	s := newTestStore(t)

	item := &model.CARateLimit{
		CAValue:       "letsencrypt",
		Scope:         "account",
		Metric:        "new_order",
		Limit:         300,
		WindowSeconds: 10800,
		Note:          "实测值",
	}
	if err := s.CreateCARateLimit(item); err != nil {
		t.Fatalf("创建实际限速失败: %v", err)
	}
	if item.ID <= 0 {
		t.Fatal("创建后 ID 未填充")
	}

	duplicate, err := s.CARateLimitExists(item.CAValue, item.Scope, item.Metric, item.Endpoint, item.WindowSeconds, 0)
	if err != nil {
		t.Fatalf("查询重复记录失败: %v", err)
	}
	if !duplicate {
		t.Fatal("相同维度应判定为重复")
	}

	got, err := s.GetCARateLimit(item.ID)
	if err != nil {
		t.Fatalf("查询实际限速失败: %v", err)
	}
	if got.Limit != 300 || got.WindowSeconds != 10800 || got.Note != "实测值" {
		t.Fatalf("查询结果不匹配: %+v", got)
	}
	if got.Source != model.CARateLimitSourceManual {
		t.Fatalf("source = %q, want manual", got.Source)
	}

	got.Limit = 280
	got.Burst = 20
	got.Note = "更新后的实测值"
	if err := s.UpdateCARateLimit(got); err != nil {
		t.Fatalf("更新实际限速失败: %v", err)
	}
	updated, err := s.GetCARateLimit(item.ID)
	if err != nil {
		t.Fatalf("更新后查询失败: %v", err)
	}
	if updated.Limit != 280 || updated.Burst != 20 || updated.Note != "更新后的实测值" {
		t.Fatalf("更新结果不匹配: %+v", updated)
	}

	list, err := s.ListCARateLimits()
	if err != nil {
		t.Fatalf("列出实际限速失败: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("列表长度 = %d, want 1", len(list))
	}

	if err := s.DeleteCARateLimit(item.ID); err != nil {
		t.Fatalf("删除实际限速失败: %v", err)
	}
	if _, err := s.GetCARateLimit(item.ID); err == nil {
		t.Fatal("删除后仍能查询到记录")
	}
}

func TestCARateLimitObservationUpsert(t *testing.T) {
	s := newTestStore(t)

	observation := &model.CARateLimitObservation{
		CAValue:       "letsencrypt",
		Scope:         "account",
		Metric:        "new_order",
		Limit:         300,
		WindowSeconds: 10800,
		Status:        "pending",
		Detail:        "too many new orders (300) in the last 3h0m0s",
	}
	if err := s.UpsertCARateLimitObservation(observation); err != nil {
		t.Fatalf("写入观测建议失败: %v", err)
	}
	pending, err := s.ListPendingCARateLimitObservations()
	if err != nil {
		t.Fatalf("查询观测建议失败: %v", err)
	}
	if len(pending) != 1 {
		t.Fatalf("待处理建议 = %d, want 1", len(pending))
	}

	// 同一维度再次观测只刷新详情，不新增记录。
	observation.RetryAfterSeconds = 120
	if err := s.UpsertCARateLimitObservation(observation); err != nil {
		t.Fatalf("刷新观测建议失败: %v", err)
	}
	pending, err = s.ListPendingCARateLimitObservations()
	if err != nil {
		t.Fatalf("刷新后查询失败: %v", err)
	}
	if len(pending) != 1 || pending[0].RetryAfterSeconds != 120 {
		t.Fatalf("刷新结果不匹配: %+v", pending)
	}

	if err := s.SetCARateLimitObservationStatus(pending[0].ID, "accepted"); err != nil {
		t.Fatalf("更新观测状态失败: %v", err)
	}
	pending, err = s.ListPendingCARateLimitObservations()
	if err != nil {
		t.Fatalf("更新状态后查询失败: %v", err)
	}
	if len(pending) != 0 {
		t.Fatalf("已处理建议仍出现在待处理列表: %+v", pending)
	}
}
