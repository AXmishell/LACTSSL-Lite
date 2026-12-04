package protocol

import (
	"encoding/json"
	"testing"
)

// TestDNSManifestLabelKeysJSON 确认 DNS manifest 的 label_key / placeholder_key /
// help_key 能按原样从 JSON 解码到协议结构，供宿主写入元数据缓存。
func TestDNSManifestLabelKeysJSON(t *testing.T) {
	const raw = `{
		"protocol": "v1",
		"providers": [
			{
				"id": "demo",
				"name": "Demo DNS",
				"fields": [
					{
						"key": "all_inkl_password",
						"label_key": "meta.field.password.label",
						"placeholder_key": "meta.field.api_host.placeholder",
						"help_key": "meta.field.api_url.help",
						"type": "password"
					},
					{
						"key": "enabled",
						"label_key": "meta.field.boolean.true",
						"type": "switch",
						"options": [
							{
								"label": "Literal",
								"label_key": "meta.field.boolean.true",
								"value": "on"
							}
						]
					}
				]
			}
		]
	}`

	var manifest DNSManifest
	if err := json.Unmarshal([]byte(raw), &manifest); err != nil {
		t.Fatalf("unmarshal DNS manifest: %v", err)
	}
	if len(manifest.Providers) != 1 {
		t.Fatalf("providers = %d, want 1", len(manifest.Providers))
	}
	fields := manifest.Providers[0].Fields
	if len(fields) != 2 {
		t.Fatalf("fields = %d, want 2", len(fields))
	}

	password := fields[0]
	if password.Key != "all_inkl_password" {
		t.Errorf("field[0].Key = %q, want %q", password.Key, "all_inkl_password")
	}
	if password.LabelKey != "meta.field.password.label" {
		t.Errorf("field[0].LabelKey = %q, want %q", password.LabelKey, "meta.field.password.label")
	}
	if password.PlaceholderKey != "meta.field.api_host.placeholder" {
		t.Errorf("field[0].PlaceholderKey = %q, want %q", password.PlaceholderKey, "meta.field.api_host.placeholder")
	}
	if password.HelpKey != "meta.field.api_url.help" {
		t.Errorf("field[0].HelpKey = %q, want %q", password.HelpKey, "meta.field.api_url.help")
	}
	if password.Label != "" {
		t.Errorf("field[0].Label = %q, want empty because only label_key was given", password.Label)
	}

	enabled := fields[1]
	if enabled.Key != "enabled" {
		t.Errorf("field[1].Key = %q, want %q", enabled.Key, "enabled")
	}
	if enabled.LabelKey != "meta.field.boolean.true" {
		t.Errorf("field[1].LabelKey = %q, want %q", enabled.LabelKey, "meta.field.boolean.true")
	}
	if enabled.Label != "" {
		t.Errorf("field[1].Label = %q, want empty because only label_key was given", enabled.Label)
	}
	if enabled.PlaceholderKey != "" || enabled.HelpKey != "" {
		t.Errorf("field[1] placeholder/help keys = %q/%q, want empty", enabled.PlaceholderKey, enabled.HelpKey)
	}
	if len(enabled.Options) != 1 {
		t.Fatalf("field[1].Options = %d, want 1", len(enabled.Options))
	}
	option := enabled.Options[0]
	if option.Label != "Literal" {
		t.Errorf("option.Label = %q, want %q", option.Label, "Literal")
	}
	if option.LabelKey != "meta.field.boolean.true" {
		t.Errorf("option.LabelKey = %q, want %q", option.LabelKey, "meta.field.boolean.true")
	}
	if option.Value != "on" {
		t.Errorf("option.Value = %q, want %q", option.Value, "on")
	}
}

// TestDeployManifestLabelKeysJSON 确认部署 manifest 的 fields / deploy_fields
// 以及选项都能保留 label_key / placeholder_key / help_key。
func TestDeployManifestLabelKeysJSON(t *testing.T) {
	const raw = `{
		"protocol": "v1",
		"deployers": [
			{
				"id": "demo",
				"name": "Demo Deploy",
				"fields": [
					{
						"key": "host",
						"label_key": "meta.field.host.label",
						"placeholder_key": "meta.field.api_host.placeholder",
						"help_key": "meta.field.api_url.help",
						"type": "text",
						"options": [
							{
								"label": "Literal",
								"label_key": "meta.field.boolean.true",
								"value": "on"
							}
						]
					}
				],
				"deploy_fields": [
					{
						"key": "cert_path",
						"label_key": "meta.field.cert_path.label",
						"placeholder_key": "meta.field.api_host.placeholder",
						"help_key": "meta.field.api_url.help",
						"type": "text"
					},
					{
						"key": "literal_only",
						"label": "Literal Label",
						"type": "text"
					}
				]
			}
		]
	}`

	var manifest DeployManifest
	if err := json.Unmarshal([]byte(raw), &manifest); err != nil {
		t.Fatalf("unmarshal deploy manifest: %v", err)
	}
	if len(manifest.Deployers) != 1 {
		t.Fatalf("deployers = %d, want 1", len(manifest.Deployers))
	}
	deployer := manifest.Deployers[0]
	if len(deployer.Fields) != 1 {
		t.Fatalf("fields = %d, want 1", len(deployer.Fields))
	}
	if len(deployer.DeployFields) != 2 {
		t.Fatalf("deploy_fields = %d, want 2", len(deployer.DeployFields))
	}

	field := deployer.Fields[0]
	if field.Key != "host" {
		t.Errorf("Fields[0].Key = %q, want %q", field.Key, "host")
	}
	if field.LabelKey != "meta.field.host.label" {
		t.Errorf("Fields[0].LabelKey = %q, want %q", field.LabelKey, "meta.field.host.label")
	}
	if field.PlaceholderKey != "meta.field.api_host.placeholder" {
		t.Errorf("Fields[0].PlaceholderKey = %q, want %q", field.PlaceholderKey, "meta.field.api_host.placeholder")
	}
	if field.HelpKey != "meta.field.api_url.help" {
		t.Errorf("Fields[0].HelpKey = %q, want %q", field.HelpKey, "meta.field.api_url.help")
	}
	if field.Label != "" {
		t.Errorf("Fields[0].Label = %q, want empty because only label_key was given", field.Label)
	}
	if len(field.Options) != 1 {
		t.Fatalf("Fields[0].Options = %d, want 1", len(field.Options))
	}
	option := field.Options[0]
	if option.Label != "Literal" {
		t.Errorf("option.Label = %q, want %q", option.Label, "Literal")
	}
	if option.LabelKey != "meta.field.boolean.true" {
		t.Errorf("option.LabelKey = %q, want %q", option.LabelKey, "meta.field.boolean.true")
	}
	if option.Value != "on" {
		t.Errorf("option.Value = %q, want %q", option.Value, "on")
	}

	certPath := deployer.DeployFields[0]
	if certPath.LabelKey != "meta.field.cert_path.label" {
		t.Errorf("DeployFields[0].LabelKey = %q, want %q", certPath.LabelKey, "meta.field.cert_path.label")
	}
	if certPath.PlaceholderKey != "meta.field.api_host.placeholder" {
		t.Errorf("DeployFields[0].PlaceholderKey = %q, want %q", certPath.PlaceholderKey, "meta.field.api_host.placeholder")
	}
	if certPath.HelpKey != "meta.field.api_url.help" {
		t.Errorf("DeployFields[0].HelpKey = %q, want %q", certPath.HelpKey, "meta.field.api_url.help")
	}

	literal := deployer.DeployFields[1]
	if literal.Label != "Literal Label" {
		t.Errorf("DeployFields[1].Label = %q, want %q", literal.Label, "Literal Label")
	}
	if literal.LabelKey != "" {
		t.Errorf("DeployFields[1].LabelKey = %q, want empty", literal.LabelKey)
	}
}

// TestManifestLabelKeysMarshal 确认写入元数据缓存时 label_key 不会丢失：
// 带 LabelKey 的结构重新编码后仍包含 label_key 属性。
func TestManifestLabelKeysMarshal(t *testing.T) {
	cases := []struct {
		name  string
		value any
		keys  []string
	}{
		{
			name: "dns field",
			value: DNSField{
				Key:            "all_inkl_password",
				LabelKey:       "meta.field.password.label",
				PlaceholderKey: "meta.field.api_host.placeholder",
				HelpKey:        "meta.field.api_url.help",
				Type:           "password",
			},
			keys: []string{"label_key", "placeholder_key", "help_key"},
		},
		{
			name: "dns option",
			value: DNSOption{
				Label:    "Literal",
				LabelKey: "meta.field.boolean.true",
				Value:    "on",
			},
			keys: []string{"label_key"},
		},
		{
			name: "deploy field",
			value: DeployField{
				Key:            "cert_path",
				LabelKey:       "meta.field.cert_path.label",
				PlaceholderKey: "meta.field.api_host.placeholder",
				HelpKey:        "meta.field.api_url.help",
				Type:           "text",
			},
			keys: []string{"label_key", "placeholder_key", "help_key"},
		},
		{
			name: "deploy option",
			value: DeployOption{
				Label:    "Literal",
				LabelKey: "meta.field.boolean.true",
				Value:    "on",
			},
			keys: []string{"label_key"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.value)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			var decoded map[string]any
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatalf("unmarshal marshaled JSON: %v", err)
			}
			for _, key := range tc.keys {
				if _, ok := decoded[key]; !ok {
					t.Errorf("marshaled JSON %s missing %q: %s", tc.name, key, raw)
				}
			}
		})
	}
}
