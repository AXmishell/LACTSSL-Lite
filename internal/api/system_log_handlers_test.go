package api

import (
	"testing"

	"lactssl/internal/i18n"
)

// TestValidSystemLogComponentAcceptsACME 确保系统日志接口允许按 acme 组件筛选。
func TestValidSystemLogComponentAcceptsACME(t *testing.T) {
	for _, component := range []string{"acme", "acmeclient"} {
		if !validSystemLogComponent(component) {
			t.Fatalf("validSystemLogComponent(%q) = false, want true", component)
		}
	}
}

// TestLogComponentLabelACME 确保导出系统日志时 ACME 组件使用可读名称。
func TestLogComponentLabelACME(t *testing.T) {
	cases := []struct {
		locale    i18n.Locale
		component string
		want      string
	}{
		{i18n.Locale("zh-CN"), "acme", "ACME"},
		{i18n.Locale("zh-CN"), "acmeclient", "ACME 客户端"},
		{i18n.Locale("en-US"), "acme", "ACME"},
		{i18n.Locale("en-US"), "acmeclient", "ACME Client"},
	}
	for _, tc := range cases {
		if got := logComponentLabel(tc.locale, tc.component); got != tc.want {
			t.Fatalf("logComponentLabel(%q, %q) = %q, want %q", tc.locale, tc.component, got, tc.want)
		}
	}
}
