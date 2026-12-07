package dnsplugin

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	hostcommon "lactssl/internal/plugin/internal/host/common"
	luaplugin "lactssl/internal/plugin/internal/runtime/lua"
	contract "lactssl/internal/plugin/sdk/contract"
)

// TestMain 让测试二进制同时充当 Lua runner，使 Discover 可以在测试中
// 真正执行脚本的 manifest 动作，而不依赖预先构建的主程序。
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "__lua_run" {
		os.Exit(luaplugin.Main(os.Args[2:]))
	}
	hostcommon.LuaRunner = os.Args[0]
	os.Exit(m.Run())
}

func v2DNSManifest() Manifest {
	return Manifest{
		Schema:  contract.Schema,
		Kind:    string(contract.KindDNS),
		ID:      "cloudflare",
		Name:    "Cloudflare",
		Version: "1.0.0",
		Runtime: contract.RuntimeLua,
		Interfaces: []contract.InterfaceRef{
			{Name: contract.InterfaceDNSProvider, Version: "1", Methods: []string{"present", "cleanup"}},
		},
		Permissions: []contract.Permission{
			contract.PermissionDNSWrite,
			contract.PermissionNetworkHTTPS,
		},
		Metadata: json.RawMessage(`{"providers":[{"id":"cloudflare","name":"Cloudflare","fields":[{"key":"api_token","type":"password","secret":true}]}]}`),
	}
}

func TestNormalizeValidateV2Manifest(t *testing.T) {
	manifest := v2DNSManifest()
	if err := manifest.NormalizeV2(); err != nil {
		t.Fatalf("NormalizeV2() error = %v", err)
	}
	if len(manifest.Providers) != 1 || manifest.Providers[0].ID != "cloudflare" {
		t.Fatalf("NormalizeV2() providers = %#v, want cloudflare", manifest.Providers)
	}
	if err := validateManifest(manifest); err != nil {
		t.Fatalf("validateManifest() error = %v", err)
	}
}

func TestValidateV2ManifestRequiresDNSWritePermission(t *testing.T) {
	manifest := v2DNSManifest()
	manifest.Permissions = []contract.Permission{contract.PermissionNetworkHTTPS}
	err := manifest.NormalizeV2()
	if err == nil || !strings.Contains(err.Error(), string(contract.PermissionDNSWrite)) {
		t.Fatalf("NormalizeV2() error = %v, want missing %q", err, contract.PermissionDNSWrite)
	}
}

func TestValidateNonV2ManifestRejected(t *testing.T) {
	manifest := Manifest{
		Name:      "Cloudflare",
		Version:   "1.0.0",
		Providers: []ManifestProvider{{ID: "cloudflare", Name: "Cloudflare"}},
	}
	if err := validateManifest(manifest); err == nil {
		t.Fatal("validateManifest() accepted non-v2 manifest")
	}
}

// TestV2PermissionsReachRuntime 验证 v2 清单声明的权限会通过适配器传入
// 脚本运行时；脚本在 present 中检查 lactssl.http 是否可用。
func TestV2PermissionsReachRuntime(t *testing.T) {
	const script = `
local plugin = {}
plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "permcheck",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "dns.provider", version = "1", methods = {"present", "cleanup"} },
  },
  permissions = { "dns:write", "network:https" },
  metadata = { providers = { { id = "permcheck" } } },
}
function plugin.present(ctx)
  if lactssl.http == nil then return nil, "http module missing" end
  return true
end
function plugin.cleanup(ctx) return true end
return plugin
`
	dir := t.TempDir()
	scriptDir := filepath.Join(dir, "permcheck")
	if err := os.MkdirAll(scriptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scriptDir, "permcheck.lua"), []byte(script), 0o600); err != nil {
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
	plugin, ok := Lookup("permcheck")
	if !ok {
		t.Fatal("Discover() did not register permcheck")
	}
	provider, err := plugin.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := provider.Present("example.com", "token", "key-auth"); err != nil {
		t.Fatalf("Present() failed, permission env not applied: %v", err)
	}
}

// TestDiscoverV2PilotScript 端到端验证 v2 清单发现：真实执行 cloudflare.lua
// 的 manifest，归一化 metadata.providers，并通过注册表暴露服务商。
func TestDiscoverV2PilotScript(t *testing.T) {
	source := filepath.Join("..", "..", "..", "..", "..", "plugins", "main", "plugins", "dns", "cloudflare", "cloudflare.lua")
	raw, err := os.ReadFile(source)
	if err != nil {
		t.Skipf("试点脚本不存在: %v", err)
	}
	dir := t.TempDir()
	scriptDir := filepath.Join(dir, "cloudflare")
	if err := os.MkdirAll(scriptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scriptDir, "cloudflare.lua"), raw, 0o600); err != nil {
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
	if result.Providers != 1 {
		t.Fatalf("Discover() providers = %d, want 1", result.Providers)
	}
	plugin, ok := Lookup("cloudflare")
	if !ok {
		t.Fatal("Discover() did not register cloudflare")
	}
	if plugin.Source() != SourceLua {
		t.Fatalf("plugin source = %q, want %q", plugin.Source(), SourceLua)
	}
	metadata, ok := ExternalProviderInfo("cloudflare")
	if !ok {
		t.Fatal("Discover() did not publish provider metadata")
	}
	if metadata.ID != "cloudflare" || len(metadata.Fields) == 0 {
		t.Fatalf("unexpected metadata: %+v", metadata)
	}
}
