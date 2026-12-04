package dnsplugin

import (
	"errors"
	"strings"
	"testing"

	"lactssl/internal/dnsprovider"
	protocol "lactssl/pluginsdk/protocol"
)

// TestLuaProviderRecordCNAMEWithoutCapability 验证未声明 record-write-v1 的
// 服务商不会把 CNAME 静默降级为 TXT，也不会启动插件脚本。
func TestLuaPluginNewOnlyExposesRecordWriterWithCapability(t *testing.T) {
	legacy, err := (&luaPlugin{provider: ManifestProvider{ID: "legacy"}}).New(nil)
	if err != nil {
		t.Fatalf("legacy New() error = %v", err)
	}
	if _, ok := legacy.(dnsprovider.RecordWriter); ok {
		t.Fatal("legacy provider unexpectedly implements RecordWriter")
	}
	modern, err := (&luaPlugin{provider: ManifestProvider{
		ID:           "modern",
		Capabilities: []string{protocol.FeatureRecordWrite},
	}}).New(nil)
	if err != nil {
		t.Fatalf("modern New() error = %v", err)
	}
	if _, ok := modern.(dnsprovider.RecordWriter); !ok {
		t.Fatal("record-write-v1 provider does not implement RecordWriter")
	}
}

func TestLuaProviderRecordCNAMEWithoutCapability(t *testing.T) {
	provider := &luaRecordProvider{luaProvider: &luaProvider{provider: ManifestProvider{ID: "test"}}}
	record := dnsprovider.Record{
		Domain: "example.com",
		Name:   "_acme-challenge.example.com",
		Type:   "CNAME",
		Value:  "target.example.net",
	}
	if err := provider.PresentRecord(record); !errors.Is(err, dnsprovider.ErrRecordUnsupported) {
		t.Fatalf("PresentRecord CNAME error = %v, want ErrRecordUnsupported", err)
	}
	if err := provider.CleanUpRecord(record); !errors.Is(err, dnsprovider.ErrRecordUnsupported) {
		t.Fatalf("CleanUpRecord CNAME error = %v, want ErrRecordUnsupported", err)
	}
}

func TestLuaProviderRecordValidation(t *testing.T) {
	provider := &luaRecordProvider{luaProvider: &luaProvider{provider: ManifestProvider{ID: "test"}}}
	longName := strings.Repeat("a", 256)
	longValue := strings.Repeat("b", 4097)
	cases := []struct {
		name   string
		record dnsprovider.Record
		want   string
	}{
		{
			name:   "empty name",
			record: dnsprovider.Record{Value: "value"},
			want:   "记录名为空",
		},
		{
			name:   "empty value",
			record: dnsprovider.Record{Name: "_acme-challenge.example.com"},
			want:   "记录值为空",
		},
		{
			name:   "name too long",
			record: dnsprovider.Record{Name: longName, Value: "value"},
			want:   "记录名超过",
		},
		{
			name:   "value too long",
			record: dnsprovider.Record{Name: "_acme-challenge.example.com", Value: longValue},
			want:   "记录值超过",
		},
		{
			name:   "control character in name",
			record: dnsprovider.Record{Name: "_acme-challenge.example.com\n", Value: "value"},
			want:   "控制字符",
		},
		{
			name:   "control character in value",
			record: dnsprovider.Record{Name: "_acme-challenge.example.com", Value: "value\x00"},
			want:   "控制字符",
		},
		{
			name:   "unsupported type",
			record: dnsprovider.Record{Name: "_acme-challenge.example.com", Type: "A", Value: "192.0.2.1"},
			want:   "不支持记录类型",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := provider.PresentRecord(tc.record)
			if err == nil {
				t.Fatal("PresentRecord succeeded, want validation error")
			}
			if errors.Is(err, dnsprovider.ErrRecordUnsupported) {
				t.Fatalf("PresentRecord error = %v, want input validation error", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("PresentRecord error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestLuaProviderRecordTXTWithoutCapability(t *testing.T) {
	provider := &luaRecordProvider{luaProvider: &luaProvider{provider: ManifestProvider{ID: "test"}}}
	err := provider.PresentRecord(dnsprovider.Record{
		Domain: "example.com",
		Name:   "_acme-challenge.example.com",
		Type:   "TXT",
		Value:  "value",
	})
	if !errors.Is(err, dnsprovider.ErrRecordUnsupported) {
		t.Fatalf("PresentRecord TXT error = %v, want ErrRecordUnsupported", err)
	}
}

func TestLuaProviderNormalizeRecord(t *testing.T) {
	provider := &luaProvider{provider: ManifestProvider{
		ID:           "test",
		Capabilities: []string{protocol.FeatureRecordWrite},
	}}
	normalized, err := provider.normalizeRecord(dnsprovider.Record{
		Name:  "_acme-challenge.example.com",
		Value: "value",
	})
	if err != nil {
		t.Fatalf("normalizeRecord default type error = %v", err)
	}
	if normalized.Type != "TXT" {
		t.Fatalf("normalized type = %q, want TXT", normalized.Type)
	}

	withCNAME := &luaProvider{provider: ManifestProvider{
		ID:           "test",
		Capabilities: []string{protocol.FeatureRecordWrite},
	}}
	normalized, err = withCNAME.normalizeRecord(dnsprovider.Record{
		Name:  "_acme-challenge.example.com",
		Type:  "cname",
		Value: "target.example.net",
	})
	if err != nil {
		t.Fatalf("normalizeRecord CNAME error = %v", err)
	}
	if normalized.Type != "CNAME" {
		t.Fatalf("normalized type = %q, want CNAME", normalized.Type)
	}
}

// TestLuaProviderRecordCNAMEWithRecordWrite 验证仅声明 record-write-v1 的
// 服务商也能通过 CNAME 记录校验，无需额外的 CNAME 能力位。
func TestLuaProviderRecordCNAMEWithRecordWrite(t *testing.T) {
	provider := &luaProvider{provider: ManifestProvider{
		ID:           "test",
		Capabilities: []string{protocol.FeatureRecordWrite},
	}}
	normalized, err := provider.normalizeRecord(dnsprovider.Record{
		Name:  "_acme-challenge.example.com",
		Type:  "CNAME",
		Value: "target.example.net",
	})
	if err != nil {
		t.Fatalf("normalizeRecord CNAME error = %v", err)
	}
	if normalized.Type != "CNAME" {
		t.Fatalf("normalized type = %q, want CNAME", normalized.Type)
	}
}
