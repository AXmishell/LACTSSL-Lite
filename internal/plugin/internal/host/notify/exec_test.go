package notifyplugin

import (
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

func v2NotifyManifest() Manifest {
	return Manifest{
		Schema:  contract.Schema,
		Kind:    string(contract.KindNotify),
		ID:      "telegram",
		Name:    "Telegram",
		Version: "1.0.0",
		Runtime: contract.RuntimeLua,
		Interfaces: []contract.InterfaceRef{
			{Name: contract.InterfaceNotifier, Version: "1", Methods: []string{"send"}},
		},
		Permissions: []contract.Permission{
			contract.PermissionNotifySend,
			contract.PermissionNetworkHTTPS,
		},
		Metadata: json.RawMessage(`{"channels":[{"id":"telegram","name":"Telegram","fields":[{"key":"bot_token","type":"password","secret":true,"required":true}]}]}`),
	}
}

func TestNormalizeValidateV2Manifest(t *testing.T) {
	manifest := v2NotifyManifest()
	if err := manifest.NormalizeV2(); err != nil {
		t.Fatalf("NormalizeV2() error = %v", err)
	}
	if len(manifest.Channels) != 1 || manifest.Channels[0].ID != "telegram" {
		t.Fatalf("NormalizeV2() channels = %#v, want telegram", manifest.Channels)
	}
	if err := validateManifest(manifest); err != nil {
		t.Fatalf("validateManifest() error = %v", err)
	}
}

func TestNormalizeV2ManifestRejectsUnknownPermission(t *testing.T) {
	manifest := v2NotifyManifest()
	manifest.Permissions = append(manifest.Permissions, contract.Permission("root"))
	err := manifest.NormalizeV2()
	if err == nil || !strings.Contains(err.Error(), "未知权限") {
		t.Fatalf("NormalizeV2() error = %v, want unknown permission", err)
	}
}

func TestValidateV1ManifestKeepsProtocolCheck(t *testing.T) {
	manifest := Manifest{
		Protocol: protocolVersion,
		Name:     "Telegram",
		Version:  "1.0.0",
		Channels: []ManifestChannel{{ID: "telegram", Name: "Telegram"}},
	}
	if err := validateManifest(manifest); err != nil {
		t.Fatalf("validateManifest() error = %v", err)
	}
	manifest.Protocol = "v3"
	if err := validateManifest(manifest); err == nil {
		t.Fatal("validateManifest() accepted unsupported v1 protocol")
	}
}

// TestV2PermissionsReachRuntime 验证通知插件的 v2 权限会传入脚本运行时。
func TestV2PermissionsReachRuntime(t *testing.T) {
	const script = `
local plugin = {}
plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "notify",
  id = "permcheck",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "notifier", version = "1", methods = {"send"} },
  },
  permissions = { "notify:send", "network:https" },
  metadata = { channels = { { id = "permcheck" } } },
}
function plugin.send(ctx)
  if lactssl.notify == nil then return nil, "notify module missing" end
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
	notifier, ok := Lookup("permcheck")
	if !ok {
		t.Fatal("Discover() did not register permcheck")
	}
	if err := notifier.Notify(nil, Message{Title: "title", Body: "body"}); err != nil {
		t.Fatalf("Notify() failed, permission env not applied: %v", err)
	}
}
