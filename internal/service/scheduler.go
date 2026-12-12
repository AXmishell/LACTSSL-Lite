package service

import (
	"context"
	"strconv"
	"strings"
	"time"

	"lactssl/internal/model"
	"lactssl/internal/store"
)

// SettingSchedulerEnabled 是后台调度器的开关设置项。
// 缺失或无法解析时按启用处理，保持旧版本行为。
const SettingSchedulerEnabled = "scheduler.enabled"

// SchedulerEnabled 读取调度器开关。
func SchedulerEnabled(st *store.Store) bool {
	if st == nil {
		return true
	}
	value, err := st.GetSetting(SettingSchedulerEnabled)
	if err != nil {
		return true
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return true
	}
	if enabled, err := strconv.ParseBool(value); err == nil {
		return enabled
	}
	switch strings.ToLower(value) {
	case "on", "yes":
		return true
	case "off", "no":
		return false
	}
	return true
}

// SchedulerEnabled 返回当前实例的调度器开关。
func (m *Manager) SchedulerEnabled() bool { return SchedulerEnabled(m.Store) }

// Start 启动后台调度循环：到期任务、证书监控和日常清理。
func (m *Manager) Start(ctx context.Context) {
	if m.SchedulerEnabled() {
		m.ensureResumed()
	}

	go func() {
		// 启动后先等待几秒，确保 HTTP 服务已就绪。
		time.Sleep(5 * time.Second)
		m.tick()

		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		maintenance := time.NewTicker(6 * time.Hour)
		defer maintenance.Stop()
		for {
			select {
			case <-ctx.Done():
				// 调度器启停属于进程运行事件，写入系统日志而不是操作日志。
				logger().Info("后台调度器已停止")
				return
			case <-ticker.C:
				m.tick()
			case <-maintenance.C:
				if !m.SchedulerEnabled() || !m.secretsReady() {
					continue
				}
				if err := m.Store.Maintenance(); err != nil {
					logger().Error("维护清理失败", "error", err)
				}
				// 定期对账，清理失去关联的 DNS 挑战记录。
				m.ReconcileDNSCleanup(time.Now().UTC())
			}
		}
	}()
}

// secretsReady 判断敏感数据是否可访问。数据库锁定期间所有依赖敏感字段的
// 后台工作都应暂停，但协程本身保持运行，解锁后下一轮 tick 自动恢复。
func (m *Manager) secretsReady() bool {
	if m.SecretsReady == nil {
		return true
	}
	return m.SecretsReady()
}

// ensureResumed 在敏感数据首次可用时恢复上次中断的任务。
// 锁定启动时 Start 会先调用一次但直接返回；解锁后 tick 再调用并真正执行。
func (m *Manager) ensureResumed() {
	if !m.secretsReady() {
		return
	}
	m.resumeOnce.Do(func() {
		// 只恢复上次进程遗留的 running 任务。调度器可能在解锁后才启动，
		// 此时当前进程内可能有用户刚手动触发的任务，不能把它们重置。
		m.Store.ResetRunningTasksBefore(m.startedAt)
		// 启动时清理上次进程遗留的 DNS 挑战记录；异步执行避免阻塞调度启动。
		go m.ReconcileDNSCleanup(time.Now().UTC())
		// 进程崩溃可能让挑战停在 processing；普通重启（不触发升级迁移）时
		// 调度器启停属于进程运行事件，写入系统日志而不是操作日志。
		logger().Info("后台调度器已启动")
	})
}

func (m *Manager) tick() {
	if !m.SchedulerEnabled() || !m.secretsReady() {
		return
	}
	m.ensureResumed()
	now := time.Now().UTC()
	// 先处理超时零信订单和待清理的 DNS 记录，避免继续重试或长期残留。
	m.ExpireStaleZotrusOrders(now)
	m.ProcessPendingDNSCleanup(now)
	tasks, err := m.Store.DueTasks(now)
	if err != nil {
		logger().Error("查询到期任务失败", "error", err)
	} else {
		for _, task := range tasks {
			// 任务可能刚被手动触发，数据库状态还未来得及变为 running；
			// 直接跳过，避免把“任务正在执行中”当作调度错误刷日志。
			if _, loaded := m.running.Load(task.ID); loaded {
				continue
			}
			if _, loaded := m.queued.Load(task.ID); loaded {
				continue
			}
			go func(id int64) {
				defer func() {
					if recovered := recover(); recovered != nil {
						logger().Error("定时任务 panic", "task_id", id, "panic", recovered)
						m.Store.AddExecutionLogKey("task", id, "error", "log.task.schedule_failed", map[string]any{"message": "panic recovered"})
					}
				}()
				if err := m.RunTask(id, "task.trigger.scheduled"); err != nil {
					// 错误已记录到任务日志，这里同时输出到进程日志便于排查。
					m.Store.AddExecutionLogKey("task", id, "error", "log.task.schedule_failed", map[string]any{"message": SafeError(err)})
					logger().Error("定时任务执行失败", "task_id", id, "error", SafeError(err))
				}
			}(task.ID)
		}
	}
	m.retryZotrus(now)
	monitors, err := m.Store.DueMonitors(now)
	if err != nil {
		logger().Error("查询到期监控失败", "error", err)
		return
	}
	for _, monitor := range monitors {
		go func(id int64) {
			defer func() {
				if recovered := recover(); recovered != nil {
					logger().Error("证书监控 panic", "monitor_id", id, "panic", recovered)
				}
			}()
			_ = m.CheckMonitor(id)
		}(monitor.ID)
	}
}

// retryZotrus 自动重试处于 waiting_dns 的零信任务。
// 订单 updated_at 超过 2 分钟冷却、任务仍等待且订单未超过最大年龄时才触发；
// 触发时先刷新订单 updated_at，避免写入失败时每个 tick 反复重试。
func (m *Manager) retryZotrus(now time.Time) {
	retries, err := m.Store.DueZotrusRetries(now.Add(-2*time.Minute), 10)
	if err != nil {
		logger().Error("查询零信待重试订单失败", "error", err)
		return
	}
	for _, retry := range retries {
		if _, loaded := m.running.Load(retry.TaskID); loaded {
			continue
		}
		if _, loaded := m.queued.Load(retry.TaskID); loaded {
			continue
		}
		task, loadErr := m.Store.GetTask(retry.TaskID)
		if loadErr != nil || task == nil || task.Status != "waiting_dns" {
			continue
		}
		if err := m.Store.TouchZotrusOrdersByTask(retry.TaskID); err != nil {
			logger().Warn("刷新零信订单重试时间失败", "task_id", retry.TaskID, "order_id", retry.OrderID, "error", SafeError(err))
		}
		snapshot := *task
		go func(id int64, snapshot model.Task) {
			defer func() {
				if recovered := recover(); recovered != nil {
					logger().Error("零信自动重试 panic", "task_id", id, "panic", recovered)
					m.Store.AddExecutionLogKey("task", id, "error", "log.task.schedule_failed", map[string]any{"message": "panic recovered"})
				}
			}()
			err := m.RunTaskWithOptions(id, "task.trigger.scheduled", RunOptions{
				ForceIssue:   true,
				ResumeZotrus: true,
				Task:         &snapshot,
			})
			if err != nil {
				m.Store.AddExecutionLogKey("task", id, "error", "log.task.schedule_failed", map[string]any{"message": SafeError(err)})
				logger().Error("零信自动重试失败", "task_id", id, "error", SafeError(err))
			}
		}(retry.TaskID, snapshot)
	}
}
