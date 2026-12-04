package keyring

import (
	"strings"
	"testing"
)

func TestRecoveryKeyRoundTrip(t *testing.T) {
	key, err := NewRecoveryKey()
	if err != nil {
		t.Fatalf("NewRecoveryKey: %v", err)
	}
	if !strings.HasPrefix(key, RecoveryKeyPrefix) {
		t.Fatalf("恢复密钥缺少前缀: %q", key)
	}

	payload, err := ParseRecoveryKey(key)
	if err != nil {
		t.Fatalf("ParseRecoveryKey(%q): %v", key, err)
	}
	if len(payload) != RecoveryKeySize {
		t.Fatalf("载荷长度 = %d, 期望 %d", len(payload), RecoveryKeySize)
	}

	normalized, err := NormalizeRecoveryKey(strings.ToLower(strings.ReplaceAll(key, "-", " ")))
	if err != nil {
		t.Fatalf("NormalizeRecoveryKey: %v", err)
	}
	if normalized != key {
		t.Fatalf("归一化结果 = %q, 期望 %q", normalized, key)
	}
}

func TestParseRecoveryKeyRejectsWrongPrefix(t *testing.T) {
	key, err := NewRecoveryKey()
	if err != nil {
		t.Fatalf("NewRecoveryKey: %v", err)
	}
	body := strings.TrimPrefix(key, RecoveryKeyPrefix)
	if _, err := ParseRecoveryKey("WRONG-PREFIX-" + body); err == nil {
		t.Fatal("错误前缀应被拒绝")
	}
}
