package common

import (
	"os"
	"path/filepath"
	"testing"
)

// TestProviderI18nReadsPluginDir 校验宿主直接从插件目录读取 plugin.json 与
// i18n.json，不依赖构建期生成的聚合语言包。
func TestProviderI18nReadsPluginDir(t *testing.T) {
	dir := t.TempDir()
	pluginJSON := `{
  "value": "aliyun",
  "label_key": "meta.deploy.aliyun.label",
  "desc_key": "meta.deploy.aliyun.desc"
}`
	i18nJSON := `{
  "zh-CN": {
    "meta.deploy.aliyun.label": "阿里云",
    "meta.deploy.aliyun.desc": "部署到阿里云"
  },
  "en-US": {
    "meta.deploy.aliyun.label": "Alibaba Cloud",
    "meta.deploy.aliyun.desc": "Deploy to Alibaba Cloud"
  }
}`
	if err := os.WriteFile(filepath.Join(dir, "plugin.json"), []byte(pluginJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "i18n.json"), []byte(i18nJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	script := filepath.Join(dir, "aliyun.lua")
	name, desc := ProviderI18n(script, "Aliyun")
	if name["zh-CN"] != "阿里云" || name["en-US"] != "Alibaba Cloud" {
		t.Fatalf("unexpected name i18n: %#v", name)
	}
	if desc["zh-CN"] != "部署到阿里云" {
		t.Fatalf("unexpected desc i18n: %#v", desc)
	}

	empty := t.TempDir()
	if name, desc := ProviderI18n(filepath.Join(empty, "plugin.lua"), "aliyun"); name != nil || desc != nil {
		t.Fatalf("missing plugin files should return nil, got %#v %#v", name, desc)
	}
}
