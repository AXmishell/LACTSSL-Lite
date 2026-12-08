package api

import (
	"testing"

	"lactssl/internal/model"
)

func TestNormalizeSessionIP(t *testing.T) {
	tests := []struct {
		name   string
		raw    string
		prefix int
		want   string
	}{
		{name: "ipv4 exact", raw: " 192.168.1.10 ", prefix: 64, want: "192.168.1.10"},
		{name: "ipv4 mapped", raw: "::ffff:192.168.1.10", prefix: 64, want: "192.168.1.10"},
		{name: "ipv6 slash 64", raw: "2001:db8:abcd:1234:5678:90ab:cdef:1234", prefix: 64, want: "2001:db8:abcd:1234::"},
		{name: "ipv6 slash 128", raw: "2001:db8::1", prefix: 128, want: "2001:db8::1"},
		{name: "ipv6 with zone", raw: "fe80::1%eth0", prefix: 64, want: "fe80::"},
		{name: "invalid input", raw: " not-an-ip ", prefix: 64, want: "not-an-ip"},
		{name: "empty input", raw: "   ", prefix: 64, want: ""},
		{name: "invalid prefix falls back", raw: "2001:db8:abcd:1234:5678:90ab:cdef:1234", prefix: 999, want: "2001:db8:abcd:1234::"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizeSessionIP(tc.raw, tc.prefix); got != tc.want {
				t.Fatalf("normalizeSessionIP(%q, %d) = %q, want %q", tc.raw, tc.prefix, got, tc.want)
			}
		})
	}
}

func TestNormalizeSessionPolicy(t *testing.T) {
	// 空值补默认。
	got := normalizeSessionPolicy(model.SessionPolicy{})
	want := model.DefaultSessionPolicy()
	if got != want {
		t.Fatalf("empty policy = %+v, want %+v", got, want)
	}
	// 数值裁剪到合法范围。
	got = normalizeSessionPolicy(model.SessionPolicy{
		Mode:            model.SessionModeSingle,
		IPPolicy:        model.SessionIPPolicyGuarded,
		IPWindowSeconds: 1,
		IPv6Prefix:      999,
	})
	if got.Mode != model.SessionModeSingle || got.IPPolicy != model.SessionIPPolicyGuarded {
		t.Fatalf("unexpected enum normalization: %+v", got)
	}
	if got.IPWindowSeconds != sessionPolicyWindowMin {
		t.Fatalf("window = %d, want %d", got.IPWindowSeconds, sessionPolicyWindowMin)
	}
	if got.IPv6Prefix != sessionPolicyPrefixMax {
		t.Fatalf("prefix = %d, want %d", got.IPv6Prefix, sessionPolicyPrefixMax)
	}
}
