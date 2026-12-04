package service

import (
	"context"
	"errors"
	"sync/atomic"

	"lactssl/internal/i18n"
)

// taskRun 保存一次任务运行的上下文、取消函数和停止标记。
// Manager.running 以 taskID 为键保存该结构，停止任务时据此取消运行。
type taskRun struct {
	ctx       context.Context
	cancel    context.CancelFunc
	stopped   atomic.Bool
	notifying atomic.Bool
	done      chan struct{}
}

// beginNotify 在真正发送通知前占用通知阶段。
// 返回 false 表示停止请求已经先到达，调用方必须跳过通知。
// 一旦返回 true，后续停止请求不会取消这次通知，只会阻止通知之后的动作。
func (r *taskRun) beginNotify() bool {
	if r == nil {
		return true
	}
	if r.stopped.Load() {
		return false
	}
	r.notifying.Store(true)
	if r.stopped.Load() {
		return false
	}
	return true
}

// errTaskStopped 表示任务因用户停止而提前结束，不属于执行失败。
var errTaskStopped = errors.New("task stopped")

// StopTask 请求停止正在运行的任务，并立即把数据库状态切换为 stopped。
// 停止操作不等待运行协程退出，保证单个与批量停止都能快速返回。
func (m *Manager) StopTask(taskID int64) (bool, error) {
	task, err := m.Store.GetTask(taskID)
	if err != nil {
		return false, err
	}
	// running/pending 直接停止；success/partial 仍允许停止，因为执行器先写
	// 最终状态、再发送通知，这段窗口内还未到通知步骤，必须能拦下来。
	// waiting_dns 没有运行句柄，但停止后需要清理已写入的验证记录。
	// rate_limited 虽然没有运行句柄，但停止后必须关闭自动续期并取消计划中的重试。
	// failed 已经没有运行的后续步骤，不再取消。
	switch task.Status {
	case "running", "pending", "success", "partial", "waiting_dns", "rate_limited":
	default:
		return false, nil
	}
	if value, ok := m.running.Load(taskID); ok {
		if run, ok := value.(*taskRun); ok {
			// 通知已经开始后不再取消，让这次通知完整发送。
			if run.notifying.Load() {
				return false, nil
			}
			run.stopped.Store(true)
			run.cancel()
		}
	} else if task.Status == "success" || task.Status == "partial" {
		// 没有运行句柄说明任务已经彻底结束，不能再把完成状态改成停止。
		return false, nil
	}
	// 尽量把本次已签发的最新证书关联到任务，避免停止后任务仍指向旧证书。
	certID := task.CertID
	if latest, latestErr := m.Store.LatestTaskCertificate(taskID); latestErr == nil && latest != nil {
		certID = latest.ID
	}
	wasWaitingDNS := task.Status == "waiting_dns"
	applied, err := m.Store.StopTaskRun(taskID, i18n.Encode("task.message.stopped", nil), certID)
	if err == nil && applied && wasWaitingDNS {
		// 等待验证的任务没有运行句柄，停止成功后立即清理 DNS 记录，防止继续重试。
		m.CleanupTaskDNSRecords(taskID)
	}
	return applied, err
}
