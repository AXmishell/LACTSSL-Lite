package api

import (
	"sync"
	"time"
)

const (
	unlockGuardWindow    = 10 * time.Minute
	unlockGuardThreshold = 20
	unlockGuardBaseDelay = 500 * time.Millisecond
	unlockGuardMaxDelay  = 10 * time.Second
)

// unlockGuard 在单 IP 令牌桶之外统计进程级失败次数。
// 多 IP 分布式爆破可以绕过每 IP 限流，因此额外按进程聚合；
// 超过阈值后对每次解锁校验施加渐进延迟，而不是硬封锁：
// 合法管理员仍能继续尝试，攻击者的试探成本则被线性放大。
// 采用延迟而非拒绝，也避免攻击者故意打满失败数把管理员永久挡在门外。
type unlockGuard struct {
	mu       sync.Mutex
	failures []time.Time
}

// newUnlockGuard 创建一个进程级解锁失败退避计数器。
func newUnlockGuard() *unlockGuard {
	return &unlockGuard{}
}

// Delay 返回当前应施加的延迟。只统计窗口内的失败，
// 失败数不超过阈值时不延迟，超过后按超出数量线性递增并封顶。
func (g *unlockGuard) Delay(now time.Time) time.Duration {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pruneLocked(now)
	count := len(g.failures)
	if count <= unlockGuardThreshold {
		return 0
	}
	delay := time.Duration(count-unlockGuardThreshold) * unlockGuardBaseDelay
	if delay > unlockGuardMaxDelay {
		delay = unlockGuardMaxDelay
	}
	return delay
}

// RecordFailure 记录一次口令校验失败；内部只保留窗口内的记录。
func (g *unlockGuard) RecordFailure(now time.Time) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pruneLocked(now)
	g.failures = append(g.failures, now)
}

// Reset 清空失败记录，通常用于解锁成功后恢复正常响应。
func (g *unlockGuard) Reset() {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.failures = nil
}

// pruneLocked 删除窗口外的旧失败记录，调用方必须持有锁。
func (g *unlockGuard) pruneLocked(now time.Time) {
	cutoff := now.Add(-unlockGuardWindow)
	kept := g.failures[:0]
	for _, at := range g.failures {
		if at.After(cutoff) {
			kept = append(kept, at)
		}
	}
	g.failures = kept
}
