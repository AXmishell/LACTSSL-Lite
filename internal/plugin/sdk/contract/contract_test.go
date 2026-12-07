package contract

import (
	"encoding/json"
	"strings"
	"testing"
)

func sampleManifest() Manifest {
	return Manifest{
		Schema:  Schema,
		Kind:    KindDNS,
		ID:      "cloudflare",
		Name:    "Cloudflare",
		Version: "2.0.0",
		Runtime: RuntimeLua,
		Interfaces: []InterfaceRef{
			{Name: InterfaceDNSProvider, Version: "1", Methods: []string{"present", "cleanup"}},
			{Name: InterfaceVerifyRead, Version: "1", Methods: []string{"verify"}},
		},
		Permissions: []Permission{PermissionNetworkHTTPS, PermissionDNSWrite},
		Metadata:    json.RawMessage(`{"providers":[{"id":"cloudflare"}]}`),
	}
}

func TestManifestValidate(t *testing.T) {
	manifest := sampleManifest()
	if err := manifest.ValidateForKind(KindDNS); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	if err := manifest.Negotiate(DefaultHostSupport()); err != nil {
		t.Fatalf("valid manifest failed negotiation: %v", err)
	}
}

func TestManifestRejectsUnknownInterface(t *testing.T) {
	manifest := sampleManifest()
	manifest.Interfaces = append(manifest.Interfaces, InterfaceRef{Name: "nope", Version: "1"})
	err := manifest.Validate()
	if err == nil || !strings.Contains(err.Error(), "未知能力接口") {
		t.Fatalf("expected unknown interface error, got %v", err)
	}
}

func TestManifestRejectsMissingRequiredMethod(t *testing.T) {
	manifest := sampleManifest()
	manifest.Interfaces[0].Methods = []string{"present"}
	err := manifest.Validate()
	if err == nil || !strings.Contains(err.Error(), "缺少必需方法") {
		t.Fatalf("expected missing method error, got %v", err)
	}
}

func TestManifestRejectsKindMismatch(t *testing.T) {
	manifest := sampleManifest()
	err := manifest.ValidateForKind(KindDeploy)
	if err == nil || !strings.Contains(err.Error(), "被放入") {
		t.Fatalf("expected kind mismatch error, got %v", err)
	}
}

func TestManifestRejectsMissingCoreInterface(t *testing.T) {
	manifest := sampleManifest()
	manifest.Interfaces = []InterfaceRef{{Name: InterfaceVerifyRead, Version: "1"}}
	err := manifest.ValidateForKind(KindDNS)
	if err == nil || !strings.Contains(err.Error(), "核心能力接口") {
		t.Fatalf("expected core interface error, got %v", err)
	}
}

func TestManifestRejectsUnknownPermission(t *testing.T) {
	manifest := sampleManifest()
	manifest.Permissions = append(manifest.Permissions, "root")
	err := manifest.Validate()
	if err == nil || !strings.Contains(err.Error(), "未知权限") {
		t.Fatalf("expected unknown permission error, got %v", err)
	}
}

func TestNegotiateRejectsNewerMinor(t *testing.T) {
	host := DefaultHostSupport()
	host.Capabilities[InterfaceDNSProvider] = NewVersion(1, 0)
	manifest := sampleManifest()
	manifest.Interfaces[0].Version = "1.1"
	err := manifest.Negotiate(host)
	if err == nil || !strings.Contains(err.Error(), "宿主最高支持") {
		t.Fatalf("expected version negotiation error, got %v", err)
	}
}

func TestNegotiateRejectsUnsupportedRuntime(t *testing.T) {
	manifest := sampleManifest()
	manifest.Runtime = RuntimeWASM
	err := manifest.Negotiate(DefaultHostSupport())
	if err == nil || !strings.Contains(err.Error(), "不支持运行时") {
		t.Fatalf("expected runtime error, got %v", err)
	}
}

func TestRequiredPermissionsIncludeCapabilityPermissions(t *testing.T) {
	manifest := sampleManifest()
	manifest.Permissions = nil
	permissions := manifest.RequiredPermissions()
	found := false
	for _, permission := range permissions {
		if permission == PermissionDNSWrite {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected capability permission to be included, got %v", permissions)
	}
}

func TestVersionParseAndCompare(t *testing.T) {
	version, err := ParseVersion("v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if version.Major != 1 || version.Minor != 2 {
		t.Fatalf("unexpected version: %+v", version)
	}
	if !version.CompatibleWith(NewVersion(1, 3)) {
		t.Fatal("expected 1.2 compatible with 1.3")
	}
	if version.CompatibleWith(NewVersion(2, 0)) {
		t.Fatal("expected 1.2 incompatible with 2.0")
	}
}

func TestSchemaJSONIsValid(t *testing.T) {
	raw, err := SchemaJSON()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("schema is not valid JSON: %v", err)
	}
	if doc["$id"] == nil {
		t.Fatal("schema missing $id")
	}
}
