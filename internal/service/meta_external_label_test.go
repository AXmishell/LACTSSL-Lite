package service

import (
	"testing"

	"lactssl/internal/i18n"
	pluginapi "lactssl/internal/plugin"
)

// findTestFieldDef 按 key 查找字段定义，找不到时终止当前测试。
func findTestFieldDef(t *testing.T, fields []FieldDef, key string) FieldDef {
	t.Helper()
	for _, field := range fields {
		if field.Key == key {
			return field
		}
	}
	t.Fatalf("field %q not found in %d fields", key, len(fields))
	return FieldDef{}
}

// assertLocalizedText 断言文案已解析：非空、不是原始 key，并与 i18n.T 一致。
func assertLocalizedText(t *testing.T, label, key, got string) {
	t.Helper()
	want := i18n.T(i18n.ZhCN, key, nil)
	if got == "" {
		t.Fatalf("%s is empty, want localized text for %q", label, key)
	}
	if got == key {
		t.Fatalf("%s = %q, want a translation rather than the raw key", label, got)
	}
	if got != want {
		t.Errorf("%s = %q, want %q (i18n.T(%q))", label, got, want, key)
	}
}

// TestExternalProviderDefLabelKeysLocalized 确认 DNS 插件字段的
// label_key / placeholder_key / help_key 以及选项 label_key 会被复制并本地化。
func TestExternalProviderDefLabelKeysLocalized(t *testing.T) {
	external := pluginapi.DNSExternalProvider{
		ID:   "demo-dns",
		Name: "Demo DNS",
		Fields: []pluginapi.DNSManifestField{
			{
				Key:            "all_inkl_password",
				LabelKey:       "meta.field.password.label",
				PlaceholderKey: "meta.field.api_host.placeholder",
				HelpKey:        "meta.field.api_url.help",
				Type:           "password",
				Options: []pluginapi.DNSManifestOption{
					{
						Label:    "literal",
						LabelKey: "meta.field.boolean.true",
						Value:    "on",
					},
				},
			},
		},
	}

	def := externalProviderDef(external).Localized(i18n.ZhCN)
	field := findTestFieldDef(t, def.Fields, "all_inkl_password")

	assertLocalizedText(t, "FieldDef.Label", "meta.field.password.label", field.Label)
	assertLocalizedText(t, "FieldDef.Placeholder", "meta.field.api_host.placeholder", field.Placeholder)
	assertLocalizedText(t, "FieldDef.Help", "meta.field.api_url.help", field.Help)

	if len(field.Options) != 1 {
		t.Fatalf("options = %d, want 1", len(field.Options))
	}
	option := field.Options[0]
	if option.Value != "on" {
		t.Errorf("option.Value = %q, want %q", option.Value, "on")
	}
	assertLocalizedText(t, "Option.Label", "meta.field.boolean.true", option.Label)
}

// TestExternalProviderDefLiteralLabelPreserved 确认没有 label_key 的字段
// 仍然展示 manifest 里的字面文案（不因新增 key 逻辑而回归）。
func TestExternalProviderDefLiteralLabelPreserved(t *testing.T) {
	external := pluginapi.DNSExternalProvider{
		ID:   "demo-literal",
		Name: "Demo Literal",
		Fields: []pluginapi.DNSManifestField{
			{
				Key:         "literal_only",
				Label:       "字面标签",
				Placeholder: "字面占位",
				Help:        "字面帮助",
				Type:        "text",
			},
		},
	}

	field := findTestFieldDef(t, externalProviderDef(external).Localized(i18n.ZhCN).Fields, "literal_only")
	if field.Label != "字面标签" {
		t.Errorf("FieldDef.Label = %q, want %q", field.Label, "字面标签")
	}
	if field.Placeholder != "字面占位" {
		t.Errorf("FieldDef.Placeholder = %q, want %q", field.Placeholder, "字面占位")
	}
	if field.Help != "字面帮助" {
		t.Errorf("FieldDef.Help = %q, want %q", field.Help, "字面帮助")
	}
}

// TestExternalDeployerDefLabelKeysLocalized 确认部署插件的 Fields 与
// DeployFields 都会复制并本地化 label_key / placeholder_key / help_key。
func TestExternalDeployerDefLabelKeysLocalized(t *testing.T) {
	external := pluginapi.DeployExternalDeployer{
		ID:   "demo-deploy",
		Name: "Demo Deploy",
		Fields: []pluginapi.DeployManifestField{
			{
				Key:      "host",
				LabelKey: "meta.field.host.label",
				Type:     "text",
				Options: []pluginapi.DeployManifestOption{
					{
						Label:    "literal",
						LabelKey: "meta.field.boolean.true",
						Value:    "on",
					},
				},
			},
		},
		DeployFields: []pluginapi.DeployManifestField{
			{
				Key:            "cert_path",
				LabelKey:       "meta.field.cert_path.label",
				PlaceholderKey: "meta.field.api_host.placeholder",
				HelpKey:        "meta.field.api_url.help",
				Type:           "text",
			},
		},
	}

	def := externalDeployerDef(external).Localized(i18n.ZhCN)

	field := findTestFieldDef(t, def.Fields, "host")
	assertLocalizedText(t, "Fields[host].Label", "meta.field.host.label", field.Label)
	if len(field.Options) != 1 {
		t.Fatalf("Fields[host].Options = %d, want 1", len(field.Options))
	}
	assertLocalizedText(t, "Fields[host].Option.Label", "meta.field.boolean.true", field.Options[0].Label)

	deployField := findTestFieldDef(t, def.DeployFields, "cert_path")
	assertLocalizedText(t, "DeployFields[cert_path].Label", "meta.field.cert_path.label", deployField.Label)
	assertLocalizedText(t, "DeployFields[cert_path].Placeholder", "meta.field.api_host.placeholder", deployField.Placeholder)
	assertLocalizedText(t, "DeployFields[cert_path].Help", "meta.field.api_url.help", deployField.Help)
}
