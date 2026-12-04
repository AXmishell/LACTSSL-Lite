package luaplugin

import (
	"strings"
	"testing"

	glua "github.com/yuin/gopher-lua"
)

func newTestRuntime(t *testing.T, cfg Config) (*runtime, *glua.LState) {
	t.Helper()
	L := glua.NewState()
	t.Cleanup(L.Close)
	rt := &runtime{config: cfg}
	rt.registerAPI(L)
	return rt, L
}

func TestManifestPhaseOmitsNetworkModules(t *testing.T) {
	_, L := newTestRuntime(t, Config{AllowNetwork: false})

	root, ok := L.GetGlobal("lactssl").(*glua.LTable)
	if !ok {
		t.Fatalf("lactssl global = %T, want *glua.LTable", L.GetGlobal("lactssl"))
	}
	for _, name := range []string{"http", "dns", "notify", "ftp", "smtp"} {
		if value := root.RawGetString(name); value != glua.LNil {
			t.Errorf("lactssl.%s must not be registered when AllowNetwork=false, got %T", name, value)
		}
	}
	// 非网络能力必须继续可用。
	for _, name := range []string{"json", "crypto", "util", "acme"} {
		if value := root.RawGetString(name); value == glua.LNil {
			t.Errorf("lactssl.%s must remain available when AllowNetwork=false", name)
		}
	}
}

func TestNetworkPhaseRegistersFTPSMTP(t *testing.T) {
	_, L := newTestRuntime(t, Config{AllowNetwork: true})

	root, ok := L.GetGlobal("lactssl").(*glua.LTable)
	if !ok {
		t.Fatalf("lactssl global = %T, want *glua.LTable", L.GetGlobal("lactssl"))
	}
	for _, name := range []string{"http", "dns", "notify", "ftp", "smtp"} {
		if value := root.RawGetString(name); value == glua.LNil {
			t.Errorf("lactssl.%s must be registered when AllowNetwork=true", name)
		}
	}
}

func TestSMTPRequiresCertificateTable(t *testing.T) {
	L := glua.NewState()
	defer L.Close()

	table := L.NewTable()
	table.RawSetString("host", glua.LString("smtp.example.com"))
	table.RawSetString("from", glua.LString("noreply@example.com"))
	table.RawSetString("to", glua.LString("admin@example.com"))

	err := smtpSendCert(L, table)
	if err == nil {
		t.Fatal("smtpSendCert() error = nil, want missing certificate error")
	}
	if !strings.Contains(err.Error(), "smtp certificate is required") {
		t.Fatalf("smtpSendCert() error = %v, want it to mention smtp certificate is required", err)
	}
}

func TestTruncateUTF8BytesSmallLimits(t *testing.T) {
	tests := []struct {
		name  string
		value string
		limit int
		want  string
	}{
		{name: "zero", value: "hello", limit: 0, want: ""},
		{name: "negative", value: "hello", limit: -1, want: ""},
		{name: "limit one ascii", value: "hello", limit: 1, want: "h"},
		{name: "limit two ascii", value: "hello", limit: 2, want: "he"},
		{name: "limit two multibyte", value: "a€b", limit: 2, want: "a"},
		{name: "limit two leading multibyte", value: "€abc", limit: 2, want: ""},
		{name: "limit three uses ellipsis", value: "hello", limit: 3, want: "..."},
		{name: "limit three multibyte uses ellipsis", value: "你好世界", limit: 3, want: "..."},
		{name: "inside limit", value: "hello", limit: 10, want: "hello"},
		{name: "zero length", value: "", limit: 5, want: ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := truncateUTF8Bytes(test.value, test.limit); got != test.want {
				t.Fatalf("truncateUTF8Bytes(%q, %d) = %q, want %q", test.value, test.limit, got, test.want)
			}
		})
	}
}
