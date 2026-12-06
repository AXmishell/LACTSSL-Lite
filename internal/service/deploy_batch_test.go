package service

import "testing"

func TestDeployObjectFieldInfoQiniuDomains(t *testing.T) {
	def := ProviderDef{
		Value: "qiniu",
		DeployFields: []FieldDef{
			{Key: "domain_type", Type: "select", Default: "cdn"},
			{Key: "domains", Type: "text", Multiple: true},
		},
	}
	key, multiple, fallback, ok := DeployObjectFieldInfo(def, map[string]string{"domain_type": "cdn"})
	if !ok {
		t.Fatal("qiniu domains field was not recognized")
	}
	if key != "domains" {
		t.Fatalf("key = %q, want domains", key)
	}
	if !multiple {
		t.Fatal("qiniu domains field should be multiple")
	}
	if !fallback {
		t.Fatal("qiniu domains field should fall back to certificate domains when empty")
	}
}
