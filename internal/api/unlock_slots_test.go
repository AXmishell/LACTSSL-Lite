package api

import (
	"sync"
	"testing"
)

func TestConcurrencyLimiterAcquireWithinCapacity(t *testing.T) {
	l := newConcurrencyLimiter(2)
	for i := 0; i < 2; i++ {
		if !l.TryAcquire() {
			t.Fatalf("容量内第 %d 次 TryAcquire 应成功", i+1)
		}
	}
}

func TestConcurrencyLimiterRejectsBeyondCapacity(t *testing.T) {
	l := newConcurrencyLimiter(2)
	l.TryAcquire()
	l.TryAcquire()
	if l.TryAcquire() {
		t.Fatal("达到上限后 TryAcquire 应返回 false")
	}
}

func TestConcurrencyLimiterReleaseAllowsReacquire(t *testing.T) {
	l := newConcurrencyLimiter(1)
	if !l.TryAcquire() {
		t.Fatal("首次 TryAcquire 应成功")
	}
	if l.TryAcquire() {
		t.Fatal("占满后 TryAcquire 应失败")
	}
	l.Release()
	if !l.TryAcquire() {
		t.Fatal("Release 后应可再次 TryAcquire")
	}
}

func TestConcurrencyLimiterNilReceiver(t *testing.T) {
	var l *concurrencyLimiter
	if !l.TryAcquire() {
		t.Fatal("nil receiver TryAcquire 应返回 true")
	}
	// Release 在 nil receiver 上不应 panic。
	l.Release()
}

func TestConcurrencyLimiterNonPositiveCapacityUnlimited(t *testing.T) {
	l := newConcurrencyLimiter(0)
	for i := 0; i < 3; i++ {
		if !l.TryAcquire() {
			t.Fatal("零容量应退化为不限制")
		}
	}
}

func TestConcurrencyLimiterConcurrentAcquire(t *testing.T) {
	const capacity = 2
	l := newConcurrencyLimiter(capacity)

	var wg sync.WaitGroup
	var mu sync.Mutex
	acquired, rejected := 0, 0
	// 所有协程同时尝试占用，等待它们全部落盘后再统一释放，确保并发竞争。
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if l.TryAcquire() {
				mu.Lock()
				acquired++
				mu.Unlock()
			} else {
				mu.Lock()
				rejected++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if acquired != capacity {
		t.Fatalf("并发占用成功数应为 %d，got %d", capacity, acquired)
	}
	if rejected != 16-capacity {
		t.Fatalf("并发拒绝数应为 %d，got %d", 16-capacity, rejected)
	}
	for i := 0; i < acquired; i++ {
		l.Release()
	}
	if !l.TryAcquire() {
		t.Fatal("全部释放后应可再次 TryAcquire")
	}
}
