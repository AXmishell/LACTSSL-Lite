package config

import (
	"strings"
	"testing"
	"time"

	"lactssl/internal/ratelimit"
)

// configWithRule 构造只包含一条限流规则覆盖项的配置，便于单独测试合并逻辑。
func configWithRule(name string, max int, windowSeconds int) *fileConfig {
	fc := &fileConfig{}
	fc.Security.RateLimit.Rules = map[string]fileRateLimitRule{
		name: {Max: &max, WindowSeconds: &windowSeconds},
	}
	return fc
}

// TestResolveRateLimitRejectsSecurityCriticalZero 验证安全关键限流不允许通过 max: 0 关闭。
func TestResolveRateLimitRejectsSecurityCriticalZero(t *testing.T) {
	names := []string{
		"crypto_unlock",
		"crypto_recover",
		"login_ip",
		"login_account",
		"login_totp",
		"reauth",
		"setup",
		"setup_restore",
		"passkey_login_begin",
		"passkey_login_fail",
		"credential_verify",
		"credential_verify_client",
		"entry",
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			_, err := resolveRateLimit(configWithRule(name, 0, 60))
			if err == nil {
				t.Fatalf("规则 %s 配置 max: 0 未返回错误", name)
			}
			if !strings.Contains(err.Error(), "security.rate_limit.rules."+name+".max") ||
				!strings.Contains(err.Error(), "不能为 0") {
				t.Fatalf("规则 %s 的错误信息不符合预期: %v", name, err)
			}
		})
	}
}

// TestResolveRateLimitAllowsZeroForNonCritical 验证非安全关键规则仍可用 max: 0 表示不限制。
func TestResolveRateLimitAllowsZeroForNonCritical(t *testing.T) {
	cfg, err := resolveRateLimit(configWithRule("monitor_check", 0, 60))
	if err != nil {
		t.Fatalf("monitor_check 配置 max: 0 不应失败: %v", err)
	}
	if got := cfg.For("monitor_check"); got.Max != 0 {
		t.Fatalf("monitor_check 的 max 未保留 0: got %d", got.Max)
	}
}

// TestResolveRateLimitMergesOverride 验证普通覆盖项能正确合并到默认配置之上。
func TestResolveRateLimitMergesOverride(t *testing.T) {
	cfg, err := resolveRateLimit(configWithRule("crypto_unlock", 7, 30))
	if err != nil {
		t.Fatalf("合法覆盖项不应失败: %v", err)
	}
	got := cfg.For("crypto_unlock")
	if got.Max != 7 {
		t.Fatalf("crypto_unlock.max 合并结果错误: got %d want 7", got.Max)
	}
	if got.Window != 30*time.Second {
		t.Fatalf("crypto_unlock.window 合并结果错误: got %v want %v", got.Window, 30*time.Second)
	}

	// 未覆盖的规则应保持内置默认值。
	defaultLoginIP := ratelimit.DefaultConfig().For("login_ip")
	if cfg.For("login_ip") != defaultLoginIP {
		t.Fatalf("未覆盖的 login_ip 未保持默认值: got %+v want %+v", cfg.For("login_ip"), defaultLoginIP)
	}
}
