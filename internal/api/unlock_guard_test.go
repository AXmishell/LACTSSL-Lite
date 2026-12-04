package api

import (
	"testing"
	"time"
)

func recordFailures(g *unlockGuard, now time.Time, n int) {
	for i := 0; i < n; i++ {
		g.RecordFailure(now)
	}
}

func TestUnlockGuardNoDelayWithinThreshold(t *testing.T) {
	g := newUnlockGuard()
	now := time.Unix(1_700_000_000, 0)
	recordFailures(g, now, unlockGuardThreshold)
	if delay := g.Delay(now); delay != 0 {
		t.Fatalf("阈值内不应延迟，got %v", delay)
	}
}

func TestUnlockGuardProgressiveDelay(t *testing.T) {
	g := newUnlockGuard()
	now := time.Unix(1_700_000_000, 0)

	recordFailures(g, now, unlockGuardThreshold+1)
	if delay := g.Delay(now); delay != 500*time.Millisecond {
		t.Fatalf("阈值+1 应为 500ms，got %v", delay)
	}

	recordFailures(g, now, 2)
	if delay := g.Delay(now); delay != 1500*time.Millisecond {
		t.Fatalf("阈值+3 应为 1.5s，got %v", delay)
	}
}

func TestUnlockGuardCapsDelay(t *testing.T) {
	g := newUnlockGuard()
	now := time.Unix(1_700_000_000, 0)
	recordFailures(g, now, unlockGuardThreshold+100)
	if delay := g.Delay(now); delay != unlockGuardMaxDelay {
		t.Fatalf("大量失败应封顶 %v，got %v", unlockGuardMaxDelay, delay)
	}
}

func TestUnlockGuardPrunesExpiredFailures(t *testing.T) {
	g := newUnlockGuard()
	now := time.Unix(1_700_000_000, 0)

	// 窗口外的旧失败不参与计数。
	recordFailures(g, now.Add(-unlockGuardWindow-time.Second), unlockGuardThreshold+5)
	if delay := g.Delay(now); delay != 0 {
		t.Fatalf("窗口外失败应被清理，got %v", delay)
	}

	// 旧失败 + 窗口内仅一次超出阈值，应只按窗口内数量计算。
	recordFailures(g, now, unlockGuardThreshold+1)
	if delay := g.Delay(now); delay != 500*time.Millisecond {
		t.Fatalf("应只统计窗口内失败，got %v", delay)
	}
}

func TestUnlockGuardReset(t *testing.T) {
	g := newUnlockGuard()
	now := time.Unix(1_700_000_000, 0)
	recordFailures(g, now, unlockGuardThreshold+10)
	if delay := g.Delay(now); delay == 0 {
		t.Fatal("Reset 前应有延迟")
	}
	g.Reset()
	if delay := g.Delay(now); delay != 0 {
		t.Fatalf("Reset 后应无延迟，got %v", delay)
	}
	if len(g.failures) != 0 {
		t.Fatalf("Reset 后不应残留记录，got %d", len(g.failures))
	}
}

func TestUnlockGuardNilReceiver(t *testing.T) {
	var g *unlockGuard
	now := time.Unix(1_700_000_000, 0)
	if delay := g.Delay(now); delay != 0 {
		t.Fatalf("nil receiver Delay 应返回 0，got %v", delay)
	}
	g.RecordFailure(now)
	g.Reset()
}
