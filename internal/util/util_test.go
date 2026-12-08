package util

import (
	"strings"
	"testing"
)

func TestValidDNSName(t *testing.T) {
	longLabel := strings.Repeat("a", 64)
	tooLong := strings.Repeat("a", 250) + ".com"
	cases := []struct {
		name  string
		value string
		want  bool
	}{
		{"单标签 localhost", "localhost", true},
		{"普通域名", "example.com", true},
		{"通配符域名", "*.example.com", true},
		{"通配符单标签", "*.localhost", true},
		{"单字符标签", "a", true},
		{"标签以连字符开头", "-bad", false},
		{"标签以连字符结尾", "bad-", false},
		{"包含下划线", "a_b", false},
		{"空字符串", "", false},
		{"标签超过 63 字符", longLabel, false},
		{"总长度超过 253 字符", tooLong, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidDNSName(tc.value); got != tc.want {
				t.Fatalf("ValidDNSName(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}
