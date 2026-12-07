package common

import (
	"os"
	"path/filepath"
	"testing"
)

// TestProviderCatalogAndTexts 校验宿主读取插件目录 i18n.json，并按 manifest
// 的 key 生成字段与选项的多语言文案。
func TestProviderCatalogAndTexts(t *testing.T) {
	dir := t.TempDir()
	i18nJSON := `{
  "zh-CN": {
    "field.host.label": "主机",
    "field.host.placeholder": "例如 api.example.com",
    "field.host.help": "填写 API 主机名",
    "field.mode.option.a": "选项 A"
  },
  "en-US": {
    "field.host.label": "Host",
    "field.host.placeholder": "e.g. api.example.com",
    "field.host.help": "API host name",
    "field.mode.option.a": "Option A"
  }
}`
	if err := os.WriteFile(filepath.Join(dir, "i18n.json"), []byte(i18nJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	catalog := ProviderCatalog(filepath.Join(dir, "plugin.lua"))
	if catalog["zh-CN"]["field.host.label"] != "主机" {
		t.Fatalf("unexpected catalog: %#v", catalog)
	}
	if catalog["en-US"]["field.host.label"] != "Host" {
		t.Fatalf("unexpected catalog: %#v", catalog)
	}

	label, placeholder, help := FieldTexts(catalog,
		"field.host.label", "field.host.placeholder", "field.host.help")
	if label["zh-CN"] != "主机" || label["en-US"] != "Host" {
		t.Fatalf("unexpected label texts: %#v", label)
	}
	if placeholder["en-US"] != "e.g. api.example.com" {
		t.Fatalf("unexpected placeholder texts: %#v", placeholder)
	}
	if help["zh-CN"] != "填写 API 主机名" {
		t.Fatalf("unexpected help texts: %#v", help)
	}
	if _, ok := label["ja-JP"]; ok {
		t.Fatalf("locales without the key must be absent: %#v", label)
	}

	if option := OptionLabel(catalog, "field.mode.option.a"); option["zh-CN"] != "选项 A" {
		t.Fatalf("unexpected option texts: %#v", option)
	}
	if option := OptionLabel(catalog, "field.mode.option.missing"); option != nil {
		t.Fatalf("missing option key should return nil, got %#v", option)
	}
	if label, placeholder, help := FieldTexts(catalog, "", "", ""); label != nil || placeholder != nil || help != nil {
		t.Fatalf("empty keys should return nil, got %#v %#v %#v", label, placeholder, help)
	}

	if catalog := ProviderCatalog(filepath.Join(t.TempDir(), "plugin.lua")); catalog != nil {
		t.Fatalf("missing i18n.json should return nil, got %#v", catalog)
	}

	broken := t.TempDir()
	if err := os.WriteFile(filepath.Join(broken, "i18n.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if catalog := ProviderCatalog(filepath.Join(broken, "plugin.lua")); catalog != nil {
		t.Fatalf("broken i18n.json should return nil, got %#v", catalog)
	}
}
