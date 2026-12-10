package config

import (
	"encoding/json"
	"testing"
	"time"

	"lactssl/internal/ratelimit"
)

type memorySettings struct {
	values map[string]string
}

func newMemorySettings() *memorySettings {
	return &memorySettings{values: map[string]string{}}
}

func (m *memorySettings) GetSetting(key string) (string, error) { return m.values[key], nil }

func (m *memorySettings) LookupSetting(key string) (string, bool, error) {
	value, ok := m.values[key]
	return value, ok, nil
}

func (m *memorySettings) SetSetting(key, value string) error {
	m.values[key] = value
	return nil
}

func (m *memorySettings) SetSettings(values map[string]string) error {
	for key, value := range values {
		m.values[key] = value
	}
	return nil
}

func TestRuntimeRoundTrip(t *testing.T) {
	st := newMemorySettings()
	want := DefaultRuntimeSettings()
	want.SessionPersistence = false
	want.RateLimit.MaxKeys = 4321
	want.RateLimit.Rules[ratelimit.LoginIP] = RateLimitRuleSetting{Max: 7, WindowSeconds: 120}
	want.Plugins.Enabled = false
	want.Plugins.Dir = "custom-dns"
	want.Plugins.Sandbox = "basic"
	want.Plugins.MemoryLimitMB = 64
	want.Plugins.TimeoutSeconds = 45
	want.Plugins.MaxOutputKB = 32
	want.LogSystem.Enabled = false
	want.LogSystem.Level = "warn"
	want.LogSystem.Access = true
	want.LogSystem.RetentionDays = 30
	want.LogSystem.MaxRows = 50000

	saved, err := ApplyRuntimeSettings(st, want)
	if err != nil {
		t.Fatalf("ApplyRuntimeSettings: %v", err)
	}
	got, err := ReadRuntimeSettings(st)
	if err != nil {
		t.Fatalf("ReadRuntimeSettings: %v", err)
	}
	if got.SessionPersistence != saved.SessionPersistence ||
		got.RateLimit.MaxKeys != saved.RateLimit.MaxKeys ||
		got.RateLimit.Rules[ratelimit.LoginIP] != saved.RateLimit.Rules[ratelimit.LoginIP] ||
		got.Plugins != saved.Plugins ||
		got.DeployPlugins != saved.DeployPlugins ||
		got.NotifyPlugins != saved.NotifyPlugins ||
		got.LogSystem != saved.LogSystem {
		t.Fatalf("round trip mismatch:\nwant %+v\ngot  %+v", saved, got)
	}
}

func TestApplyRuntimeSettingsRejectsCriticalZero(t *testing.T) {
	st := newMemorySettings()
	settings := DefaultRuntimeSettings()
	settings.RateLimit.Rules[ratelimit.LoginIP] = RateLimitRuleSetting{Max: 0, WindowSeconds: 60}
	if _, err := ApplyRuntimeSettings(st, settings); err == nil {
		t.Fatal("expected security-critical rule with max=0 to be rejected")
	}
}

func TestApplyRuntimeSettingsRejectsUnknownRule(t *testing.T) {
	st := newMemorySettings()
	settings := DefaultRuntimeSettings()
	settings.RateLimit.Rules["not_a_rule"] = RateLimitRuleSetting{Max: 1, WindowSeconds: 60}
	if _, err := ApplyRuntimeSettings(st, settings); err == nil {
		t.Fatal("expected unknown rule to be rejected")
	}
}

func TestRequiresRestart(t *testing.T) {
	prev := DefaultRuntimeSettings()
	next := prev

	next.RateLimit.Rules[ratelimit.LoginIP] = RateLimitRuleSetting{Max: 3, WindowSeconds: 60}
	if RequiresRestart(prev, next) {
		t.Fatal("changing only rate limit rules should not require a restart")
	}

	next.RateLimit.MaxKeys = prev.RateLimit.MaxKeys + 1
	if !RequiresRestart(prev, next) {
		t.Fatal("changing max_keys should require a restart")
	}
}

func TestEnsureRuntimeFallsBackToLastGood(t *testing.T) {
	st := newMemorySettings()
	st.values[RuntimeImportedKey] = "done"
	good := DefaultRuntimeSettings()
	good.RateLimit.MaxKeys = 777
	goodJSON, err := json.Marshal(good)
	if err != nil {
		t.Fatal(err)
	}
	st.values[RuntimeLastGoodKey] = string(goodJSON)
	st.values[keyRateLimitMaxKeys] = "0" // 非法值，应回退到 last_good

	cfg := &Config{}
	if err := EnsureRuntime(st, cfg); err != nil {
		t.Fatalf("EnsureRuntime: %v", err)
	}
	if cfg.RateLimit.MaxKeys != 777 {
		t.Fatalf("RateLimit.MaxKeys = %d, want 777", cfg.RateLimit.MaxKeys)
	}
}

func TestImportRuntimeSeedsSettings(t *testing.T) {
	st := newMemorySettings()
	cfg := &Config{
		SessionPersistence: false,
		RateLimit: ratelimit.Config{
			MaxKeys: 111,
			Rules: map[string]ratelimit.Rule{
				ratelimit.LoginIP: {Max: 2, Window: 30 * time.Second},
			},
		},
		Plugins: PluginsConfig{
			Enabled:       false,
			Dir:           "dns-dir",
			Sandbox:       "off",
			MemoryLimitMB: 10,
			Timeout:       20 * time.Second,
			MaxOutputKB:   30,
		},
		DeployPlugins: PluginsConfig{Enabled: true, Dir: "deploy-dir", Sandbox: "strict", MemoryLimitMB: 128, Timeout: 300 * time.Second, MaxOutputKB: 64},
		NotifyPlugins: PluginsConfig{Enabled: true, Dir: "notify-dir", Sandbox: "strict", MemoryLimitMB: 128, Timeout: 30 * time.Second, MaxOutputKB: 64},
		Log: LogConfig{
			SystemEnabled:       false,
			SystemLevel:         "error",
			SystemAccess:        true,
			SystemRetentionDays: 3,
			SystemMaxRows:       1000,
		},
		Entry:     "legacy-entry",
		PublicURL: "https://legacy.example.com",
	}
	if err := ImportRuntime(st, cfg); err != nil {
		t.Fatalf("ImportRuntime: %v", err)
	}
	if got := st.values[keySessionPersistence]; got != "false" {
		t.Fatalf("session_persistence = %q", got)
	}
	if got := st.values["plugins.dir"]; got != "dns-dir" {
		t.Fatalf("plugins.dir = %q", got)
	}
	if got := st.values[keyEntry]; got != "legacy-entry" {
		t.Fatalf("entry = %q", got)
	}
	if got := st.values[keyPublicURL]; got != "https://legacy.example.com" {
		t.Fatalf("public_url = %q", got)
	}
}
