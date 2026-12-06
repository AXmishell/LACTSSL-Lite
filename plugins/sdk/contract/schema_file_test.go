package contract

import (
	"os"
	"strings"
	"testing"
)

// TestSchemaFileUpToDate 防止 schema.json 与 Go 定义漂移。
// 修改契约字段后运行 contract schema 生成器重新生成该文件。
func TestSchemaFileUpToDate(t *testing.T) {
	raw, err := os.ReadFile("schema.json")
	if err != nil {
		t.Skipf("schema.json 尚未生成: %v", err)
	}
	want, err := SchemaJSON()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.TrimSpace(string(raw))
	expected := strings.TrimSpace(string(want))
	if got != expected {
		t.Fatalf("schema.json 与 contract.SchemaJSON() 不一致，请运行:\n  go run ./plugins/tools/plugin/contractschema -out plugins/sdk/contract/schema.json")
	}
}
