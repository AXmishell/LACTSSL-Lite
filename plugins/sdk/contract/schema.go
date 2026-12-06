package contract

import "encoding/json"

// SchemaDocument 返回插件清单的 JSON Schema，供工具、编辑器和 CI 校验使用。
// 该 schema 与 Go 结构体保持同步；新增字段时必须同时更新这里。
func SchemaDocument() map[string]any {
	return map[string]any{
		"$schema": "https://json-schema.org/draft/2020-12/schema",
		"$id":     "https://lactssl.dev/schema/plugin-v2.json",
		"title":   "LACTSSL-Lite plugin manifest v2",
		"type":    "object",
		"required": []string{
			"schema", "kind", "id", "version", "runtime", "interfaces", "metadata",
		},
		"additionalProperties": false,
		"properties": map[string]any{
			"schema":  map[string]any{"const": Schema},
			"kind":    map[string]any{"enum": []string{string(KindDNS), string(KindDeploy), string(KindNotify)}},
			"id":      map[string]any{"type": "string", "pattern": `^[a-z0-9][a-z0-9_.-]{0,127}$`},
			"name":    map[string]any{"type": "string", "maxLength": 128},
			"version": map[string]any{"type": "string", "pattern": `^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$`},
			"runtime": map[string]any{"type": "string", "minLength": 1},
			"entry":   map[string]any{"type": "string", "maxLength": 256},
			"interfaces": map[string]any{
				"type":     "array",
				"minItems": 1,
				"maxItems": 16,
				"items": map[string]any{
					"type":                 "object",
					"required":             []string{"name", "version"},
					"additionalProperties": false,
					"properties": map[string]any{
						"name":    map[string]any{"type": "string", "minLength": 1},
						"version": map[string]any{"type": "string", "pattern": `^[0-9]+(\.[0-9]+){0,2}$`},
						"methods": map[string]any{
							"type":     "array",
							"maxItems": 16,
							"items":    map[string]any{"type": "string", "minLength": 1},
						},
					},
				},
			},
			"permissions": map[string]any{
				"type":     "array",
				"maxItems": 32,
				"items":    map[string]any{"type": "string", "minLength": 1},
			},
			"metadata": map[string]any{"type": "object"},
		},
	}
}

// SchemaJSON 返回格式化的 JSON Schema 字节。
func SchemaJSON() ([]byte, error) {
	return json.MarshalIndent(SchemaDocument(), "", "  ")
}
