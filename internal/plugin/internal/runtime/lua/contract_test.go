package luaplugin

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	contract "lactssl/internal/plugin/sdk/contract"
)

const contractScript = `
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "test",
  name = "Test",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "dns.provider", version = "1", methods = {"present", "cleanup"} },
  },
  permissions = { "network:https", "dns:write" },
  metadata = { providers = { { id = "test" } } },
}

function plugin.present(ctx) return true end
function plugin.cleanup(ctx) return true end
function plugin.probe(ctx) return lactssl.http ~= nil end
function plugin.fail(ctx)
  return nil, lactssl.contract.error("auth_failed", "bad token", false)
end

return plugin
`

func writeContractScript(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.lua")
	if err := os.WriteFile(path, []byte(contractScript), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDescribeContractScript(t *testing.T) {
	path := writeContractScript(t)
	raw, err := Describe(context.Background(), path, Config{})
	if err != nil {
		t.Fatal(err)
	}
	result := struct {
		Manifest contract.Manifest `json:"manifest"`
		Methods  []string          `json:"methods"`
	}{}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if result.Manifest.Schema != contract.Schema {
		t.Fatalf("unexpected schema: %q", result.Manifest.Schema)
	}
	if !result.Manifest.HasInterface(contract.InterfaceDNSProvider) {
		t.Fatalf("missing dns.provider interface: %+v", result.Manifest.Interfaces)
	}
	found := map[string]bool{}
	for _, method := range result.Methods {
		found[method] = true
	}
	for _, method := range []string{"present", "cleanup", "probe", "fail"} {
		if !found[method] {
			t.Fatalf("method %q not discovered: %v", method, result.Methods)
		}
	}
}

func TestContractPermissionsGateModules(t *testing.T) {
	path := writeContractScript(t)
	cfg := Config{ContractSchema: contract.Schema}

	result, err := Execute(context.Background(), path, "probe", nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if result != false {
		t.Fatalf("expected http module to be hidden without permission, got %v", result)
	}

	cfg.Permissions = []string{"network:https"}
	result, err = Execute(context.Background(), path, "probe", nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if result != true {
		t.Fatalf("expected http module to be registered with permission, got %v", result)
	}
}

func TestContractStructuredError(t *testing.T) {
	path := writeContractScript(t)
	_, err := Execute(context.Background(), path, "fail", nil, Config{ContractSchema: contract.Schema})
	if err == nil {
		t.Fatal("expected error")
	}
	var contractErr *contract.Error
	if !errors.As(err, &contractErr) {
		t.Fatalf("expected contract.Error, got %T: %v", err, err)
	}
	if contractErr.Code != contract.CodeAuthFailed {
		t.Fatalf("unexpected error code: %q", contractErr.Code)
	}
	if contractErr.Message != "bad token" {
		t.Fatalf("unexpected error message: %q", contractErr.Message)
	}
}

func TestCheckURLPermission(t *testing.T) {
	rt := &runtime{config: Config{
		ContractSchema: contract.Schema,
		Permissions:    []string{"network:https"},
	}}
	if err := rt.checkURLPermission("https://example.com"); err != nil {
		t.Fatalf("https should be allowed: %v", err)
	}
	if err := rt.checkURLPermission("http://example.com"); err == nil {
		t.Fatal("http should require network:http")
	}
	rt.config.Permissions = append(rt.config.Permissions, "network:http")
	if err := rt.checkURLPermission("http://example.com"); err != nil {
		t.Fatalf("http should be allowed after declaring permission: %v", err)
	}
	legacy := &runtime{config: Config{}}
	if err := legacy.checkURLPermission("http://example.com"); err != nil {
		t.Fatalf("legacy scripts should keep previous behavior: %v", err)
	}
}
