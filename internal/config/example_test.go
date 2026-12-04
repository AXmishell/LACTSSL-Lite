package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"lactssl/internal/ratelimit"
)

const embeddedTemplatePath = "config.yaml.example"

// TestEmbeddedTemplateIsValid 确保编译进程序的配置模板始终是合法配置。
// 该模板会在首次启动时直接复制为 config.yaml，历史上出现过全角标点导致 YAML 解析失败的问题。
func TestEmbeddedTemplateIsValid(t *testing.T) {
	if _, err := os.Stat(embeddedTemplatePath); err != nil {
		t.Fatalf("模板文件不存在: %v", err)
	}
	if len(defaultConfigTemplate) == 0 {
		t.Fatal("内嵌模板为空")
	}
	if err := ValidateFile(embeddedTemplatePath); err != nil {
		t.Fatalf("内嵌配置模板不是合法配置: %v", err)
	}
}

// TestEmbeddedTemplateMatchesDefaults 确保模板中的显式值与代码内置默认值一致。
// 模板是首次启动生成的配置文件实体，一旦两者漂移，新安装与老配置会出现不同行为。
func TestEmbeddedTemplateMatchesDefaults(t *testing.T) {
	got := defaults()
	if err := yaml.Unmarshal(defaultConfigTemplate, got); err != nil {
		t.Fatalf("解析内嵌模板失败: %v", err)
	}

	// 模板显式列出限流规则，先按启动逻辑合并，再与内置默认限流配置比较。
	gotRate, err := resolveRateLimit(got)
	if err != nil {
		t.Fatalf("模板限流配置不合法: %v", err)
	}
	wantRate := ratelimit.DefaultConfig()
	if !reflect.DeepEqual(gotRate, wantRate) {
		t.Fatalf("模板限流配置与内置默认值不一致:\n got: %+v\nwant: %+v", gotRate, wantRate)
	}

	// 限流部分已单独比较；其余字段清零限流配置，并统一 nil/空切片表示后整体比较。
	got.Security.RateLimit.MaxKeys = 0
	got.Security.RateLimit.Rules = nil
	want := defaults()
	want.Security.RateLimit.MaxKeys = 0
	want.Security.RateLimit.Rules = nil
	normalizeTemplateValues(got)
	normalizeTemplateValues(want)

	if !reflect.DeepEqual(*got, *want) {
		t.Fatalf("内嵌模板的默认值与代码默认值不一致:\n got: %+v\nwant: %+v", *got, *want)
	}
}

func normalizeTemplateValues(fc *fileConfig) {
	if len(fc.Server.TrustedProxies) == 0 {
		fc.Server.TrustedProxies = nil
	}
}

// TestLoadFromCreatesConfigFromTemplate 验证首次启动会把内嵌模板复制为 config.yaml，
// 并在保持注释的情况下补齐 jwt_secret 与 salt。
func TestLoadFromCreatesConfigFromTemplate(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	path := filepath.Join(dir, "config.yaml")
	cfg, err := LoadFrom(path)
	if err != nil {
		t.Fatalf("LoadFrom 失败: %v", err)
	}
	if want := defaults().Security.SessionPersistence; cfg.SessionPersistence != want {
		t.Fatalf("session_persistence 未按模板生效: got %v want %v", cfg.SessionPersistence, want)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取生成的 config.yaml 失败: %v", err)
	}
	content := string(data)
	if !strings.HasPrefix(content, "# LACTSSL-Lite 配置文件") {
		t.Fatal("首次启动的 config.yaml 不是由内嵌模板复制生成")
	}
	if strings.Contains(content, `jwt_secret: ""`) {
		t.Fatal("首次启动后 jwt_secret 未写入")
	}
	if strings.Contains(content, `salt: ""`) {
		t.Fatal("首次启动后 salt 未写入")
	}
}
