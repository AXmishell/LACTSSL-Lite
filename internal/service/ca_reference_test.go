package service

import (
	"testing"

	"lactssl/internal/caref"
)

// TestBuiltinCAHasRateLimitReference 防止新增内置 CA 时漏配公共 CA 限速参考值。
func TestBuiltinCAHasRateLimitReference(t *testing.T) {
	if len(CADefs) == 0 {
		t.Fatal("CADefs is empty")
	}
	for _, ca := range CADefs {
		if !caref.Has(ca.Value) {
			t.Errorf("builtin CA %q has no rate limit reference profile", ca.Value)
		}
	}
}
