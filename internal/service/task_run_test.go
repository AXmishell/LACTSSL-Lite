package service

import (
	"context"
	"testing"
	"time"

	"lactssl/internal/model"
)

// TestStopTaskClearsAutoRenewSchedule 验证停止运行中的任务会：
// 1) 取消运行上下文；2) 状态变为 stopped；3) 关闭自动续期并清空下次执行时间。
func TestStopTaskClearsAutoRenewSchedule(t *testing.T) {
	m := newRegisterTestManager(t)
	task := &model.Task{
		Name:      "stop-running-task",
		Domains:   []string{"example.com"},
		Challenge: "dns01",
		Enabled:   true,
		Status:    "running",
	}
	if err := m.Store.CreateTask(task); err != nil {
		t.Fatalf("创建任务失败: %v", err)
	}
	next := time.Now().UTC().Add(time.Hour)
	if err := m.Store.SetTaskNextRun(task.ID, &next); err != nil {
		t.Fatalf("设置下次执行时间失败: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	run := &taskRun{ctx: ctx, cancel: cancel, done: make(chan struct{})}
	m.running.Store(task.ID, run)
	defer m.running.Delete(task.ID)

	stopped, err := m.StopTask(task.ID)
	if err != nil {
		t.Fatalf("停止任务失败: %v", err)
	}
	if !stopped {
		t.Fatal("任务处于 running 状态，StopTask 应返回 true")
	}
	if ctx.Err() == nil {
		t.Fatal("停止任务后运行上下文应已取消")
	}

	saved, err := m.Store.GetTask(task.ID)
	if err != nil {
		t.Fatalf("读取任务失败: %v", err)
	}
	if saved.Status != "stopped" {
		t.Fatalf("任务状态 = %q, 期望 stopped", saved.Status)
	}
	if saved.Enabled {
		t.Fatal("停止任务后应关闭自动续期")
	}
	if saved.NextRunAt != nil {
		t.Fatalf("停止任务后不应保留下次执行时间: %v", saved.NextRunAt)
	}
}

// TestStopTaskAssociatesLatestCertificate 验证停止时即使本次尚未执行到最终
// 状态写库，也会把刚签发的最新证书关联到任务，避免证书变成孤儿记录。
func TestStopTaskAssociatesLatestCertificate(t *testing.T) {
	m := newRegisterTestManager(t)
	task := &model.Task{
		Name:      "stop-issued-cert-task",
		Domains:   []string{"example.com"},
		Challenge: "dns01",
		Enabled:   true,
		Status:    "running",
	}
	if err := m.Store.CreateTask(task); err != nil {
		t.Fatalf("创建任务失败: %v", err)
	}
	cert := &model.Certificate{
		TaskID:        task.ID,
		Domains:       []string{"example.com"},
		PrimaryDomain: "example.com",
		Status:        "valid",
		NotAfter:      time.Now().UTC().Add(24 * time.Hour),
	}
	if err := m.Store.CreateCertificate(cert); err != nil {
		t.Fatalf("创建证书失败: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	run := &taskRun{ctx: ctx, cancel: cancel, done: make(chan struct{})}
	m.running.Store(task.ID, run)
	defer m.running.Delete(task.ID)

	if stopped, err := m.StopTask(task.ID); err != nil || !stopped {
		t.Fatalf("停止任务失败: stopped=%v err=%v", stopped, err)
	}
	saved, err := m.Store.GetTask(task.ID)
	if err != nil {
		t.Fatalf("读取任务失败: %v", err)
	}
	if saved.CertID != cert.ID {
		t.Fatalf("任务 cert_id = %d, 期望最新证书 %d", saved.CertID, cert.ID)
	}
}

// TestStopTaskAllowsRateLimited 验证限流等待中的任务可以被用户强制终止，
// 终止后关闭自动续期并取消计划中的自动重试。
func TestStopTaskAllowsRateLimited(t *testing.T) {
	m := newRegisterTestManager(t)
	task := &model.Task{
		Name:      "stop-rate-limited",
		Domains:   []string{"example.com"},
		Challenge: "dns01",
		Enabled:   true,
		AutoRenew: true,
		Status:    "rate_limited",
	}
	if err := m.Store.CreateTask(task); err != nil {
		t.Fatalf("创建任务失败: %v", err)
	}
	next := time.Now().UTC().Add(time.Hour)
	if err := m.Store.SetTaskNextRun(task.ID, &next); err != nil {
		t.Fatalf("设置下次执行时间失败: %v", err)
	}

	stopped, err := m.StopTask(task.ID)
	if err != nil {
		t.Fatalf("停止 rate_limited 任务失败: %v", err)
	}
	if !stopped {
		t.Fatal("rate_limited 任务应能被停止")
	}
	saved, err := m.Store.GetTask(task.ID)
	if err != nil {
		t.Fatalf("读取任务失败: %v", err)
	}
	if saved.Status != "stopped" {
		t.Fatalf("任务状态 = %q, 期望 stopped", saved.Status)
	}
	if saved.Enabled {
		t.Fatal("停止限流等待任务后应关闭自动续期")
	}
	if saved.NextRunAt != nil {
		t.Fatalf("停止限流等待任务后不应保留下次执行时间: %v", saved.NextRunAt)
	}
}

// TestStopTaskAllowsWaitingDNS 验证等待零信 DNS 验证的任务可以被用户停止，
// 停止后不再参与自动重试。
func TestStopTaskAllowsWaitingDNS(t *testing.T) {
	m := newRegisterTestManager(t)
	task := &model.Task{
		Name:      "stop-waiting-dns",
		Domains:   []string{"example.com"},
		Challenge: "dns01",
		Enabled:   true,
		Status:    "waiting_dns",
	}
	if err := m.Store.CreateTask(task); err != nil {
		t.Fatalf("创建任务失败: %v", err)
	}

	stopped, err := m.StopTask(task.ID)
	if err != nil {
		t.Fatalf("停止 waiting_dns 任务失败: %v", err)
	}
	if !stopped {
		t.Fatal("waiting_dns 任务应能被停止")
	}
	saved, err := m.Store.GetTask(task.ID)
	if err != nil {
		t.Fatalf("读取任务失败: %v", err)
	}
	if saved.Status != "stopped" {
		t.Fatalf("任务状态 = %q, 期望 stopped", saved.Status)
	}
}

// TestStopTaskNotificationPhase 验证通知阶段：
// 尚未开始通知时可以停止；通知已经开始后不再取消，让它完整发送。
func TestStopTaskNotificationPhase(t *testing.T) {
	t.Run("before notify", func(t *testing.T) {
		m := newRegisterTestManager(t)
		task := &model.Task{
			Name:      "stop-before-notify",
			Domains:   []string{"example.com"},
			Challenge: "dns01",
			Enabled:   true,
			Status:    "success",
		}
		if err := m.Store.CreateTask(task); err != nil {
			t.Fatalf("创建任务失败: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		run := &taskRun{ctx: ctx, cancel: cancel, done: make(chan struct{})}
		m.running.Store(task.ID, run)
		defer m.running.Delete(task.ID)

		stopped, err := m.StopTask(task.ID)
		if err != nil || !stopped {
			t.Fatalf("通知前停止失败: stopped=%v err=%v", stopped, err)
		}
		if ctx.Err() == nil {
			t.Fatal("通知前停止应取消运行上下文")
		}
		saved, err := m.Store.GetTask(task.ID)
		if err != nil || saved.Status != "stopped" {
			t.Fatalf("通知前停止后状态 = %+v, err=%v", saved, err)
		}
	})

	t.Run("notifying", func(t *testing.T) {
		m := newRegisterTestManager(t)
		task := &model.Task{
			Name:      "stop-while-notifying",
			Domains:   []string{"example.com"},
			Challenge: "dns01",
			Enabled:   true,
			Status:    "success",
		}
		if err := m.Store.CreateTask(task); err != nil {
			t.Fatalf("创建任务失败: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		run := &taskRun{ctx: ctx, cancel: cancel, done: make(chan struct{})}
		run.notifying.Store(true)
		m.running.Store(task.ID, run)
		defer m.running.Delete(task.ID)

		stopped, err := m.StopTask(task.ID)
		if err != nil {
			t.Fatalf("通知中停止返回错误: %v", err)
		}
		if stopped {
			t.Fatal("通知已经开始时不应再停止任务")
		}
		if ctx.Err() != nil {
			t.Fatal("通知已经开始时不应取消运行上下文")
		}
	})
}

// TestFinishTaskRunCannotOverwriteStopped 验证后台任务结束时的条件更新
// 不会把用户已经停止的状态覆盖回 success/failed。
func TestFinishTaskRunCannotOverwriteStopped(t *testing.T) {
	m := newRegisterTestManager(t)
	task := &model.Task{
		Name:      "stop-race-task",
		Domains:   []string{"example.com"},
		Challenge: "dns01",
		Enabled:   true,
		Status:    "running",
	}
	if err := m.Store.CreateTask(task); err != nil {
		t.Fatalf("创建任务失败: %v", err)
	}

	stopped, err := m.Store.StopTaskRun(task.ID, "stopped by user", 0)
	if err != nil {
		t.Fatalf("停止任务失败: %v", err)
	}
	if !stopped {
		t.Fatal("running 任务应能被停止")
	}

	now := time.Now().UTC()
	applied, err := m.Store.FinishTaskRun(task.ID, "success", "done", &now, nil, 0)
	if err != nil {
		t.Fatalf("完成任务失败: %v", err)
	}
	if applied {
		t.Fatal("已停止的任务不应被 FinishTaskRun 覆盖")
	}

	saved, err := m.Store.GetTask(task.ID)
	if err != nil {
		t.Fatalf("读取任务失败: %v", err)
	}
	if saved.Status != "stopped" {
		t.Fatalf("任务状态 = %q, 期望 stopped", saved.Status)
	}
}

// TestStartTaskRunRejectsStopped 验证停止后的任务不能被旧运行实例重新置为 running。
func TestStartTaskRunRejectsStopped(t *testing.T) {
	m := newRegisterTestManager(t)
	task := &model.Task{
		Name:      "stopped-start-task",
		Domains:   []string{"example.com"},
		Challenge: "dns01",
		Enabled:   false,
		Status:    "stopped",
	}
	if err := m.Store.CreateTask(task); err != nil {
		t.Fatalf("创建任务失败: %v", err)
	}

	started, err := m.Store.StartTaskRun(task.ID, "running", time.Now().UTC())
	if err != nil {
		t.Fatalf("启动任务失败: %v", err)
	}
	if started {
		t.Fatal("stopped 任务不应被 StartTaskRun 启动")
	}
}

// TestDueTasksSkipsStopped 验证调度器不会重新拾取已停止任务。
func TestDueTasksSkipsStopped(t *testing.T) {
	m := newRegisterTestManager(t)
	past := time.Now().UTC().Add(-time.Minute)

	stopped := &model.Task{
		Name:      "due-stopped",
		Domains:   []string{"stopped.example.com"},
		Challenge: "dns01",
		Enabled:   true,
		Status:    "stopped",
	}
	pending := &model.Task{
		Name:      "due-pending",
		Domains:   []string{"pending.example.com"},
		Challenge: "dns01",
		Enabled:   true,
		Status:    "pending",
	}
	for _, task := range []*model.Task{stopped, pending} {
		if err := m.Store.CreateTask(task); err != nil {
			t.Fatalf("创建任务失败: %v", err)
		}
		if err := m.Store.SetTaskNextRun(task.ID, &past); err != nil {
			t.Fatalf("设置下次执行时间失败: %v", err)
		}
	}

	due, err := m.Store.DueTasks(time.Now().UTC())
	if err != nil {
		t.Fatalf("查询到期任务失败: %v", err)
	}
	if len(due) != 1 || due[0].ID != pending.ID {
		t.Fatalf("到期任务 = %+v, 期望只返回 pending 任务 %d", due, pending.ID)
	}
}
