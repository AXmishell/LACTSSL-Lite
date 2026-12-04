package service

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"

	"lactssl/internal/dnsprovider"
	"lactssl/internal/model"
)

type fakeRecordProvider struct {
	presents []dnsprovider.Record
	cleanups []dnsprovider.Record
}

func (f *fakeRecordProvider) Present(domain, token, keyAuth string) error { return nil }
func (f *fakeRecordProvider) CleanUp(domain, token, keyAuth string) error { return nil }

func (f *fakeRecordProvider) PresentRecord(record dnsprovider.Record) error {
	f.presents = append(f.presents, record)
	return nil
}

func (f *fakeRecordProvider) CleanUpRecord(record dnsprovider.Record) error {
	f.cleanups = append(f.cleanups, record)
	return nil
}

type plainProvider struct{}

func (plainProvider) Present(domain, token, keyAuth string) error { return nil }
func (plainProvider) CleanUp(domain, token, keyAuth string) error { return nil }

type legacyRecordProvider struct {
	presented bool
	cleaned   bool
}

func (p *legacyRecordProvider) Present(domain, token, keyAuth string) error {
	p.presented = true
	return nil
}

func (p *legacyRecordProvider) CleanUp(domain, token, keyAuth string) error {
	p.cleaned = true
	return nil
}

func newRecordTestProvider(routes map[string]model.DNSRoute, providers map[int64]dnsprovider.Provider) *routedDNSProvider {
	return &routedDNSProvider{
		routes:     routes,
		providers:  providers,
		used:       make(map[string]int64),
		recordUsed: make(map[string]int64),
	}
}

func TestRoutedDNSProviderRecordRouting(t *testing.T) {
	first := &fakeRecordProvider{}
	second := &fakeRecordProvider{}
	provider := newRecordTestProvider(
		map[string]model.DNSRoute{
			"example.com":     {Domain: "example.com", DNSAccountID: 1},
			"sub.example.com": {Domain: "sub.example.com", DNSAccountID: 2},
		},
		map[int64]dnsprovider.Provider{1: first, 2: second},
	)

	record := dnsprovider.Record{
		Domain: "example.com",
		Name:   "_acme-challenge.example.com",
		Type:   "TXT",
		Value:  "value-1",
	}
	if err := provider.PresentRecord(record); err != nil {
		t.Fatalf("PresentRecord error = %v", err)
	}
	if len(first.presents) != 1 || len(second.presents) != 0 {
		t.Fatalf("present routing: first=%d second=%d, want 1/0", len(first.presents), len(second.presents))
	}
	if err := provider.CleanUpRecord(record); err != nil {
		t.Fatalf("CleanUpRecord error = %v", err)
	}
	if len(first.cleanups) != 1 || len(second.cleanups) != 0 {
		t.Fatalf("cleanup routing: first=%d second=%d, want 1/0", len(first.cleanups), len(second.cleanups))
	}

	// Domain 未命中路由时，按记录名的最长后缀选择 sub.example.com。
	suffixRecord := dnsprovider.Record{
		Domain: "unrouted.example.net",
		Name:   "_acme-challenge.deep.sub.example.com.",
		Type:   "TXT",
		Value:  "value-2",
	}
	if err := provider.PresentRecord(suffixRecord); err != nil {
		t.Fatalf("PresentRecord suffix error = %v", err)
	}
	if len(first.presents) != 1 || len(second.presents) != 1 {
		t.Fatalf("suffix routing: first=%d second=%d, want 1/1", len(first.presents), len(second.presents))
	}
	if err := provider.CleanUpRecord(suffixRecord); err != nil {
		t.Fatalf("CleanUpRecord suffix error = %v", err)
	}
	if len(first.cleanups) != 1 || len(second.cleanups) != 1 {
		t.Fatalf("suffix cleanup: first=%d second=%d, want 1/1", len(first.cleanups), len(second.cleanups))
	}
}

func TestRoutedDNSProviderRecordFillsZone(t *testing.T) {
	first := &fakeRecordProvider{}
	provider := newRecordTestProvider(
		map[string]model.DNSRoute{
			"example.com": {Domain: "example.com", Zone: "example.com", DNSAccountID: 1},
		},
		map[int64]dnsprovider.Provider{1: first},
	)
	record := dnsprovider.Record{
		Domain: "example.com",
		Name:   "_acme-challenge.example.com",
		Type:   "TXT",
		Value:  "value",
	}
	if err := provider.PresentRecord(record); err != nil {
		t.Fatalf("PresentRecord error = %v", err)
	}
	if len(first.presents) != 1 {
		t.Fatalf("presents = %d, want 1", len(first.presents))
	}
	if got := first.presents[0].Zone; got != "example.com" {
		t.Fatalf("record zone = %q, want example.com", got)
	}
}

func TestRoutedDNSProviderRecordCleanupUsesTrackedProvider(t *testing.T) {
	first := &fakeRecordProvider{}
	second := &fakeRecordProvider{}
	provider := newRecordTestProvider(
		map[string]model.DNSRoute{
			"example.com": {Domain: "example.com", DNSAccountID: 1},
		},
		map[int64]dnsprovider.Provider{1: first, 2: second},
	)
	record := dnsprovider.Record{
		Domain: "example.com",
		Name:   "_acme-challenge.example.com",
		Type:   "TXT",
		Value:  "value",
	}
	if err := provider.PresentRecord(record); err != nil {
		t.Fatalf("PresentRecord error = %v", err)
	}
	// 路由在 Present 后被移除：清理仍应回到记录时的账户。
	delete(provider.routes, "example.com")
	if err := provider.CleanUpRecord(record); err != nil {
		t.Fatalf("CleanUpRecord error = %v", err)
	}
	if len(first.cleanups) != 1 || len(second.cleanups) != 0 {
		t.Fatalf("tracked cleanup: first=%d second=%d, want 1/0", len(first.cleanups), len(second.cleanups))
	}
	if len(provider.recordUsed) != 0 {
		t.Fatalf("recordUsed entries = %d, want 0", len(provider.recordUsed))
	}
}

func TestRoutedDNSProviderLegacyStandardFallback(t *testing.T) {
	legacy := &legacyRecordProvider{}
	provider := newRecordTestProvider(
		map[string]model.DNSRoute{"example.com": {Domain: "example.com", DNSAccountID: 1}},
		map[int64]dnsprovider.Provider{1: legacy},
	)
	const keyAuth = "key-auth"
	sum := sha256.Sum256([]byte(keyAuth))
	record := dnsprovider.Record{
		Domain:  "example.com",
		Name:    "_acme-challenge.example.com",
		Type:    "TXT",
		Value:   base64.RawURLEncoding.EncodeToString(sum[:]),
		Token:   "token",
		KeyAuth: keyAuth,
	}
	if err := provider.PresentRecord(record); err != nil {
		t.Fatalf("PresentRecord legacy standard error = %v", err)
	}
	if !legacy.presented {
		t.Fatal("legacy Present was not called")
	}
	if err := provider.CleanUpRecord(record); err != nil {
		t.Fatalf("CleanUpRecord legacy standard error = %v", err)
	}
	if !legacy.cleaned {
		t.Fatal("legacy CleanUp was not called")
	}

	// 非标准名称不能回退到旧 Provider。
	custom := record
	custom.Name = "_token.example.com"
	if err := provider.PresentRecord(custom); !errors.Is(err, dnsprovider.ErrRecordUnsupported) {
		t.Fatalf("custom record error = %v, want ErrRecordUnsupported", err)
	}
}

func TestRoutedDNSProviderRecordUnsupported(t *testing.T) {
	provider := newRecordTestProvider(
		map[string]model.DNSRoute{"example.com": {Domain: "example.com", DNSAccountID: 1}},
		map[int64]dnsprovider.Provider{1: plainProvider{}},
	)
	record := dnsprovider.Record{
		Domain: "example.com",
		Name:   "_acme-challenge.example.com",
		Type:   "TXT",
		Value:  "value",
	}
	if err := provider.PresentRecord(record); !errors.Is(err, dnsprovider.ErrRecordUnsupported) {
		t.Fatalf("PresentRecord error = %v, want ErrRecordUnsupported", err)
	}
	if err := provider.CleanUpRecord(record); !errors.Is(err, dnsprovider.ErrRecordUnsupported) {
		t.Fatalf("CleanUpRecord error = %v, want ErrRecordUnsupported", err)
	}

	cname := record
	cname.Type = "CNAME"
	cname.Value = "target.example.net"
	if err := provider.PresentRecord(cname); !errors.Is(err, dnsprovider.ErrCNAMENotSupported) {
		t.Fatalf("PresentRecord CNAME error = %v, want ErrCNAMENotSupported", err)
	}
	if err := provider.CleanUpRecord(cname); !errors.Is(err, dnsprovider.ErrCNAMENotSupported) {
		t.Fatalf("CleanUpRecord CNAME error = %v, want ErrCNAMENotSupported", err)
	}
}

func TestRoutedDNSProviderRecordSingleProviderFallback(t *testing.T) {
	first := &fakeRecordProvider{}
	provider := newRecordTestProvider(
		map[string]model.DNSRoute{"example.com": {Domain: "example.com", DNSAccountID: 1}},
		map[int64]dnsprovider.Provider{1: first},
	)
	record := dnsprovider.Record{
		Name:  "_acme-challenge.other.example.net",
		Type:  "TXT",
		Value: "value",
	}
	if err := provider.PresentRecord(record); err != nil {
		t.Fatalf("PresentRecord fallback error = %v", err)
	}
	if len(first.presents) != 1 {
		t.Fatalf("fallback presents = %d, want 1", len(first.presents))
	}
	if err := provider.CleanUpRecord(record); err != nil {
		t.Fatalf("CleanUpRecord fallback error = %v", err)
	}
	if len(first.cleanups) != 1 {
		t.Fatalf("fallback cleanups = %d, want 1", len(first.cleanups))
	}
}
