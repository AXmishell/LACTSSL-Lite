package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/yuin/gopher-lua/parse"

	contract "lactssl/pluginsdk/contract"
)

func TestCollectLuaFilesPluginLayout(t *testing.T) {
	root := t.TempDir()
	kindDir := filepath.Join(root, "dns")
	write := func(path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("return {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	alpha := filepath.Join(kindDir, "alpha", "alpha.lua")
	beta := filepath.Join(kindDir, "beta", "beta.lua")
	legacy := filepath.Join(kindDir, "legacy.lua")
	write(alpha)
	write(beta)
	write(legacy)
	write(filepath.Join(kindDir, "alpha", "plugin.json"))
	write(filepath.Join(kindDir, "alpha", "nested", "ignored.lua"))

	got, err := collectLuaFiles(kindDir)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{alpha, beta, legacy}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("collectLuaFiles() = %v, want %v", got, want)
	}
}

func TestNormalizeVersion(t *testing.T) {
	cases := map[string]string{
		"1":       "1.0.0",
		"1.2":     "1.2.0",
		"1.2.3":   "1.2.3",
		"v1.2.3":  "1.2.3",
		" 2.0.0 ": "2.0.0",
	}
	for input, want := range cases {
		if got := normalizeVersion(input); got != want {
			t.Fatalf("normalizeVersion(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestInferCapabilitiesDNS(t *testing.T) {
	text := `
function plugin.present(ctx) return lactssl.http.request({url = "https://example.com"}) end
function plugin.cleanup(ctx) return true end
function plugin.verify(ctx) return true end
`
	interfaces, permissions := inferCapabilities(contract.KindDNS, text, []string{"verify-v1"})
	if len(interfaces) != 2 {
		t.Fatalf("interfaces = %+v, want 2", interfaces)
	}
	if interfaces[1].Name != contract.InterfaceVerifyRead {
		t.Fatalf("verify interface = %q, want %q", interfaces[1].Name, contract.InterfaceVerifyRead)
	}
	for _, want := range []string{
		string(contract.PermissionDNSWrite),
		string(contract.PermissionNetworkHTTP),
		string(contract.PermissionNetworkHTTPS),
		string(contract.PermissionNetworkPrivate),
	} {
		if !containsString(permissions, want) {
			t.Fatalf("permissions = %v, missing %q", permissions, want)
		}
	}
}

func TestInferCapabilitiesDeploySM2(t *testing.T) {
	text := `
-- capabilities = { "sm2-deploy-v1" }
function plugin.deploy(ctx) return true end
function plugin.plan(ctx) return true end
function plugin.options(ctx) return true end
function plugin.challenge(ctx) return true end
function plugin.verify(ctx) return true end
`
	interfaces, permissions := inferCapabilities(contract.KindDeploy, text, []string{"sm2-deploy-v1"})
	names := map[string]bool{}
	for _, item := range interfaces {
		names[item.Name] = true
	}
	for _, want := range []string{
		contract.InterfaceDeployer,
		contract.InterfaceVerifyRead,
		contract.InterfacePlanner,
		contract.InterfaceOptions,
		contract.InterfaceChallenger,
		contract.InterfaceSM2Deploy,
	} {
		if !names[want] {
			t.Fatalf("interfaces = %+v, missing %q", interfaces, want)
		}
	}
	if !containsString(permissions, string(contract.PermissionCryptoSM2)) {
		t.Fatalf("permissions = %v, missing crypto:sm2", permissions)
	}
}

func TestInferCapabilitiesFTP(t *testing.T) {
	text := `function plugin.deploy(ctx) return lactssl.ftp.upload(ctx) end`
	_, permissions := inferCapabilities(contract.KindDeploy, text, nil)
	if !containsString(permissions, string(contract.PermissionFTP)) {
		t.Fatalf("permissions = %v, missing ftp", permissions)
	}
	for _, unwanted := range []string{
		string(contract.PermissionNetworkHTTP),
		string(contract.PermissionNetworkHTTPS),
		string(contract.PermissionNetworkPrivate),
	} {
		if containsString(permissions, unwanted) {
			t.Fatalf("permissions = %v, unexpected %q", permissions, unwanted)
		}
	}
}

func TestManifestLines(t *testing.T) {
	raw := []byte(`local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "Test",
  providers = { { id = "test" } },
}

function plugin.present(ctx) return true end
`)
	start, end, err := manifestLines(raw)
	if err != nil {
		t.Fatal(err)
	}
	if start != 3 || end != 7 {
		t.Fatalf("manifest lines = %d-%d, want 3-7", start, end)
	}
}

func TestRenderManifestIsValidLua(t *testing.T) {
	rendered := renderManifest(
		"test",
		"Test",
		"1.0.0",
		[]interfaceSpec{{Name: contract.InterfaceDNSProvider, Version: "1", Methods: []string{"present", "cleanup"}}},
		[]string{"dns:write", "network:https"},
		map[string]any{"providers": []any{map[string]any{"id": "test"}}},
	)
	source := "local plugin = {}\n\n" + rendered + "\nreturn plugin\n"
	if _, err := parse.Parse(bytes.NewReader([]byte(source)), "test.lua"); err != nil {
		t.Fatalf("rendered manifest is not valid Lua: %v\n%s", err, rendered)
	}
	if !strings.Contains(rendered, `schema = "lactssl.plugin/v2"`) {
		t.Fatalf("rendered manifest missing schema:\n%s", rendered)
	}
}

func TestLuaStringEscaping(t *testing.T) {
	got := luaString("a\"b\\c\nd")
	want := `"a\"b\\c\nd"`
	if got != want {
		t.Fatalf("luaString() = %q, want %q", got, want)
	}
}
