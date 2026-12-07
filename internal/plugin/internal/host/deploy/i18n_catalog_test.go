package deployplugin

import "testing"

// TestApplyCatalogI18n 校验发现流程用插件目录文案填充认证字段、部署字段
// 与选项，且 manifest 显式提供的 *I18n 优先。
func TestApplyCatalogI18n(t *testing.T) {
	catalog := map[string]map[string]string{
		"zh-CN": {
			"field.token.label":       "令牌",
			"field.token.help":        "API 令牌",
			"field.target.label":      "部署对象",
			"field.target.option.cdn": "CDN",
			"field.keep.label":        "目录文案",
		},
		"en-US": {
			"field.token.label":       "Token",
			"field.token.help":        "API token",
			"field.target.label":      "Target",
			"field.target.option.cdn": "CDN",
			"field.keep.label":        "Catalog label",
		},
	}
	fields := []ManifestField{
		{Key: "token", LabelKey: "field.token.label", HelpKey: "field.token.help"},
	}
	deployFields := []ManifestField{
		{
			Key:      "target",
			LabelKey: "field.target.label",
			Options: []ManifestOption{
				{Value: "cdn", LabelKey: "field.target.option.cdn"},
			},
		},
		{
			Key:       "keep",
			LabelKey:  "field.keep.label",
			LabelI18n: map[string]string{"zh-CN": "显式文案"},
		},
	}

	applyCatalogI18n(catalog, fields)
	applyCatalogI18n(catalog, deployFields)

	if fields[0].LabelI18n["zh-CN"] != "令牌" || fields[0].HelpI18n["en-US"] != "API token" {
		t.Fatalf("unexpected auth field i18n: %#v %#v", fields[0].LabelI18n, fields[0].HelpI18n)
	}
	if deployFields[0].LabelI18n["zh-CN"] != "部署对象" {
		t.Fatalf("unexpected deploy field i18n: %#v", deployFields[0].LabelI18n)
	}
	if deployFields[0].Options[0].LabelI18n["zh-CN"] != "CDN" {
		t.Fatalf("unexpected option i18n: %#v", deployFields[0].Options[0].LabelI18n)
	}
	if len(deployFields[1].LabelI18n) != 1 || deployFields[1].LabelI18n["zh-CN"] != "显式文案" {
		t.Fatalf("explicit manifest i18n must win: %#v", deployFields[1].LabelI18n)
	}

	unchanged := []ManifestField{{Key: "token", LabelKey: "field.token.label"}}
	applyCatalogI18n(nil, unchanged)
	if unchanged[0].LabelI18n != nil {
		t.Fatalf("missing catalog must not inject texts: %#v", unchanged[0].LabelI18n)
	}
}
