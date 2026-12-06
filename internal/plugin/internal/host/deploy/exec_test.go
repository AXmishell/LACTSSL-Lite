package deployplugin

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	hostcommon "lactssl/internal/plugin/internal/host/common"
	luaplugin "lactssl/internal/plugin/internal/runtime/lua"
	contract "lactssl/pluginsdk/contract"
)

// TestMain 让测试二进制同时充当 Lua runner。
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "__lua_run" {
		os.Exit(luaplugin.Main(os.Args[2:]))
	}
	hostcommon.LuaRunner = os.Args[0]
	os.Exit(m.Run())
}

func v2DeployManifest() Manifest {
	return Manifest{
		Schema:  contract.Schema,
		Kind:    string(contract.KindDeploy),
		ID:      "webhook",
		Name:    "Webhook",
		Version: "1.0.0",
		Runtime: contract.RuntimeLua,
		Interfaces: []contract.InterfaceRef{
			{Name: contract.InterfaceDeployer, Version: "1", Methods: []string{"deploy"}},
		},
		Permissions: []contract.Permission{
			contract.PermissionNetworkHTTPS,
			contract.PermissionNetworkHTTP,
		},
		Metadata: json.RawMessage(`{"deployers":[{"id":"webhook","name":"Webhook","fields":[{"key":"url","type":"text","required":true}]}]}`),
	}
}

func TestNormalizeValidateV2Manifest(t *testing.T) {
	manifest := v2DeployManifest()
	if err := manifest.NormalizeV2(); err != nil {
		t.Fatalf("NormalizeV2() error = %v", err)
	}
	if len(manifest.Deployers) != 1 || manifest.Deployers[0].ID != "webhook" {
		t.Fatalf("NormalizeV2() deployers = %#v, want webhook", manifest.Deployers)
	}
	if err := validateManifest(manifest); err != nil {
		t.Fatalf("validateManifest() error = %v", err)
	}
}

func TestValidateV2ManifestRejectsUnknownPermission(t *testing.T) {
	manifest := v2DeployManifest()
	manifest.Permissions = append(manifest.Permissions, contract.Permission("root"))
	err := manifest.NormalizeV2()
	if err == nil || !strings.Contains(err.Error(), "未知权限") {
		t.Fatalf("NormalizeV2() error = %v, want unknown permission", err)
	}
}

func TestValidateV1ManifestKeepsProtocolCheck(t *testing.T) {
	manifest := Manifest{
		Protocol:  protocolVersion,
		Name:      "Webhook",
		Version:   "1.0.0",
		Deployers: []ManifestDeployer{{ID: "webhook", Name: "Webhook"}},
	}
	if err := validateManifest(manifest); err != nil {
		t.Fatalf("validateManifest() error = %v", err)
	}
	manifest.Protocol = "v3"
	if err := validateManifest(manifest); err == nil {
		t.Fatal("validateManifest() accepted unsupported v1 protocol")
	}
}

func TestValidateChallengeToken(t *testing.T) {
	tests := []struct {
		name      string
		token     string
		tokenPath string
		wantErr   bool
	}{
		{
			name:  "standard base64url token",
			token: "kx3FqkkaxFHJboEZSjfdxpYo-xZBRmCLf1kF4dolt7ZT8vmTHYRIMJ9kGYjWMrsR",
		},
		{
			name:    "standard token rejects dot",
			token:   "token.txt",
			wantErr: true,
		},
		{
			name:      "file content allows dot",
			token:     "2C9E61FBDB562DBB2FE2F24BE833E7C5.txt",
			tokenPath: "/.well-known/pki-validation/2C9E61FBDB562DBB2FE2F24BE833E7C5.txt",
		},
		{
			name:      "file content allows newline",
			token:     "2C9E61FBDB562DBB2FE2F24BE833E7C5\nca.example",
			tokenPath: "/.well-known/pki-validation/file.txt",
		},
		{
			name:      "file content allows long token",
			token:     strings.Repeat("a", 512),
			tokenPath: "/.well-known/pki-validation/file.txt",
		},
		{
			name:      "file content rejects NUL",
			token:     "abc\x00def",
			tokenPath: "/.well-known/pki-validation/file.txt",
			wantErr:   true,
		},
		{
			name:      "file content rejects oversized token",
			token:     strings.Repeat("a", maxChallengeTokenContent+1),
			tokenPath: "/.well-known/pki-validation/file.txt",
			wantErr:   true,
		},
		{
			name:      "empty token",
			token:     "",
			tokenPath: "/.well-known/pki-validation/file.txt",
			wantErr:   true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateChallengeToken(test.token, test.tokenPath)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateChallengeToken() error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}

// TestV2PermissionsReachRuntime 验证部署插件的 v2 权限会传入脚本运行时。
func TestV2PermissionsReachRuntime(t *testing.T) {
	const script = `
local plugin = {}
plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "permcheck",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "deployer", version = "1", methods = {"deploy"} },
  },
  permissions = { "network:https" },
  metadata = { deployers = { { id = "permcheck" } } },
}
function plugin.deploy(ctx)
  if lactssl.http == nil then return nil, "http module missing" end
  return true
end
return plugin
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "permcheck.lua"), []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	UnregisterSource(SourceLua)
	t.Cleanup(func() { UnregisterSource(SourceLua) })

	result := Discover(DiscoverConfig{
		Dir:             dir,
		SandboxProfile:  "off",
		Timeout:         20 * time.Second,
		ManifestTimeout: 10 * time.Second,
	})
	if len(result.Errors) > 0 {
		t.Fatalf("Discover() errors = %v", result.Errors)
	}
	deployer, ok := Lookup("permcheck")
	if !ok {
		t.Fatal("Discover() did not register permcheck")
	}
	if err := deployer.Deploy(context.Background(), Request{}); err != nil {
		t.Fatalf("Deploy() failed, permission env not applied: %v", err)
	}
}
