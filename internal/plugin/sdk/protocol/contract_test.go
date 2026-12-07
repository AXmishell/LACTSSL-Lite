package protocol

import (
	"encoding/json"
	"strings"
	"testing"

	contract "lactssl/internal/plugin/sdk/contract"
)

func TestDNSManifestNormalizeV2(t *testing.T) {
	manifest := DNSManifest{
		Schema:  contract.Schema,
		Kind:    string(contract.KindDNS),
		ID:      "cloudflare",
		Name:    "Cloudflare",
		Version: "1.0.0",
		Runtime: contract.RuntimeLua,
		Interfaces: []contract.InterfaceRef{
			{Name: contract.InterfaceDNSProvider, Version: "1", Methods: []string{"present", "cleanup"}},
			{Name: contract.InterfaceVerifyRead, Version: "1", Methods: []string{"verify"}},
		},
		Permissions: []contract.Permission{contract.PermissionDNSWrite, contract.PermissionNetworkHTTPS},
		Metadata:    json.RawMessage(`{"providers":[{"id":"cloudflare"}]}`),
	}
	if err := manifest.NormalizeV2(); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Providers) != 1 || manifest.Providers[0].ID != "cloudflare" {
		t.Fatalf("providers not expanded: %+v", manifest.Providers)
	}
}

func TestDeployManifestNormalizeV2(t *testing.T) {
	manifest := DeployManifest{
		Schema:      contract.Schema,
		Kind:        string(contract.KindDeploy),
		ID:          "webhook",
		Version:     "1.0.0",
		Runtime:     contract.RuntimeLua,
		Interfaces:  []contract.InterfaceRef{{Name: contract.InterfaceDeployer, Version: "1", Methods: []string{"deploy"}}},
		Permissions: []contract.Permission{contract.PermissionNetworkHTTPS},
		Metadata:    json.RawMessage(`{"deployers":[{"id":"webhook"}]}`),
	}
	if err := manifest.NormalizeV2(); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Deployers) != 1 || manifest.Deployers[0].ID != "webhook" {
		t.Fatalf("deployers not expanded: %+v", manifest.Deployers)
	}
}

func TestNotifyManifestNormalizeV2(t *testing.T) {
	manifest := NotifyManifest{
		Schema:      contract.Schema,
		Kind:        string(contract.KindNotify),
		ID:          "telegram",
		Version:     "1.0.0",
		Runtime:     contract.RuntimeLua,
		Interfaces:  []contract.InterfaceRef{{Name: contract.InterfaceNotifier, Version: "1", Methods: []string{"send"}}},
		Permissions: []contract.Permission{contract.PermissionNotifySend, contract.PermissionNetworkHTTPS},
		Metadata:    json.RawMessage(`{"channels":[{"id":"telegram"}]}`),
	}
	if err := manifest.NormalizeV2(); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Channels) != 1 || manifest.Channels[0].ID != "telegram" {
		t.Fatalf("channels not expanded: %+v", manifest.Channels)
	}
}

func TestNormalizeV2RejectsUnknownPermission(t *testing.T) {
	manifest := DeployManifest{
		Schema:      contract.Schema,
		Kind:        string(contract.KindDeploy),
		ID:          "webhook",
		Version:     "1.0.0",
		Runtime:     contract.RuntimeLua,
		Interfaces:  []contract.InterfaceRef{{Name: contract.InterfaceDeployer, Version: "1"}},
		Permissions: []contract.Permission{contract.Permission("root")},
		Metadata:    json.RawMessage(`{"deployers":[{"id":"webhook"}]}`),
	}
	err := manifest.NormalizeV2()
	if err == nil || !strings.Contains(err.Error(), "未知权限") {
		t.Fatalf("expected unknown permission error, got %v", err)
	}
}

func TestNormalizeV2LeavesNonV2Untouched(t *testing.T) {
	manifest := DNSManifest{Providers: []DNSProvider{{ID: "legacy"}}}
	if err := manifest.NormalizeV2(); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Providers) != 1 || manifest.Providers[0].ID != "legacy" {
		t.Fatalf("non-v2 manifest was modified: %+v", manifest.Providers)
	}
}

func TestDeployerInterfacesRoundTrip(t *testing.T) {
	raw := `{"id":"webhook","interfaces":[{"name":"planner","version":"1","methods":["plan"]}]}`
	var deployer Deployer
	if err := json.Unmarshal([]byte(raw), &deployer); err != nil {
		t.Fatal(err)
	}
	if len(deployer.Interfaces) != 1 || deployer.Interfaces[0].Name != contract.InterfacePlanner {
		t.Fatalf("interfaces not decoded: %+v", deployer.Interfaces)
	}
}
