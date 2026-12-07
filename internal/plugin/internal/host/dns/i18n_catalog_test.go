package dnsplugin

import "testing"

// TestApplyCatalogI18n 校验发现流程用插件目录文案填充字段与选项，
// 且 manifest 显式提供的 *I18n 优先。
func TestApplyCatalogI18n(t *testing.T) {
	catalog := map[string]map[string]string{
		"zh-CN": {
			"field.host.label":       "主机",
			"field.host.placeholder": "例如 api.example.com",
			"field.host.help":        "API 主机名",
			"field.mode.option.a":    "选项 A",
			"field.keep.label":       "目录文案",
		},
		"en-US": {
			"field.host.label":       "Host",
			"field.host.placeholder": "e.g. api.example.com",
			"field.host.help":        "API host name",
			"field.mode.option.a":    "Option A",
			"field.keep.label":       "Catalog label",
		},
	}
	fields := []ManifestField{
		{
			Key:            "host",
			LabelKey:       "field.host.label",
			PlaceholderKey: "field.host.placeholder",
			HelpKey:        "field.host.help",
			Options: []ManifestOption{
				{Value: "a", LabelKey: "field.mode.option.a"},
			},
		},
		{
			Key:       "keep",
			LabelKey:  "field.keep.label",
			LabelI18n: map[string]string{"zh-CN": "显式文案"},
		},
	}

	applyCatalogI18n(catalog, fields)

	if fields[0].LabelI18n["zh-CN"] != "主机" || fields[0].LabelI18n["en-US"] != "Host" {
		t.Fatalf("unexpected label i18n: %#v", fields[0].LabelI18n)
	}
	if fields[0].PlaceholderI18n["en-US"] != "e.g. api.example.com" {
		t.Fatalf("unexpected placeholder i18n: %#v", fields[0].PlaceholderI18n)
	}
	if fields[0].HelpI18n["zh-CN"] != "API 主机名" {
		t.Fatalf("unexpected help i18n: %#v", fields[0].HelpI18n)
	}
	if fields[0].Options[0].LabelI18n["zh-CN"] != "选项 A" {
		t.Fatalf("unexpected option i18n: %#v", fields[0].Options[0].LabelI18n)
	}
	if len(fields[1].LabelI18n) != 1 || fields[1].LabelI18n["zh-CN"] != "显式文案" {
		t.Fatalf("explicit manifest i18n must win: %#v", fields[1].LabelI18n)
	}

	unchanged := []ManifestField{{Key: "host", LabelKey: "field.host.label"}}
	applyCatalogI18n(nil, unchanged)
	if unchanged[0].LabelI18n != nil {
		t.Fatalf("missing catalog must not inject texts: %#v", unchanged[0].LabelI18n)
	}
}
