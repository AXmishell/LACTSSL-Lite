package api

// maxConcurrentCryptoUnlocks 是进程内同时执行 Argon2id 解锁的请求上限。
// 每次 Argon2id 约占用 64 MiB 内存，2 个并发约 128 MiB，可为低配机器
// 留出足够余量；限制并发后，多 IP 同时发起的解锁请求也无法把进程内存打满。
// 该值是保守估计，后续可根据实测内存占用与机器规格调整。
const maxConcurrentCryptoUnlocks = 2

// concurrencyLimiter 是基于带缓冲 channel 的进程级并发限制器。
// 采用非阻塞 TryAcquire：达到上限时调用方应立即拒绝而不是排队等待，
// 避免攻击者用海量请求堆积等待中的处理协程，反而放大资源消耗。
type concurrencyLimiter struct {
	slots chan struct{}
}

// newConcurrencyLimiter 创建固定容量的限制器；capacity <= 0 表示不限制，
// 此时返回 nil，配合 nil receiver 安全的方法实现退化为无限制。
func newConcurrencyLimiter(capacity int) *concurrencyLimiter {
	if capacity <= 0 {
		return nil
	}
	return &concurrencyLimiter{slots: make(chan struct{}, capacity)}
}

// TryAcquire 非阻塞地占用一个槽位，成功返回 true。
// nil receiver（测试或未初始化）视为不限制，直接返回 true。
func (l *concurrencyLimiter) TryAcquire() bool {
	if l == nil {
		return true
	}
	select {
	case l.slots <- struct{}{}:
		return true
	default:
		return false
	}
}

// Release 释放一个槽位；nil receiver 直接返回。
// 使用 non-blocking 读取，重复释放不会阻塞或 panic。
func (l *concurrencyLimiter) Release() {
	if l == nil {
		return
	}
	select {
	case <-l.slots:
	default:
	}
}
