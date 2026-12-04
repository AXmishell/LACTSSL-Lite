package service

import (
	"errors"
	"sync"
	"testing"
	"time"

	"lactssl/internal/dnsprovider"
	"lactssl/internal/model"
	"lactssl/internal/plugin"
)

func TestRoutedDNSProviderTracksPresentedAndCleanedRecords(t *testing.T) {
	first := &fakeRecordProvider{}
	provider := newRecordTestProvider(
		map[string]model.DNSRoute{
			"example.com": {Domain: "example.com", DNSAccountID: 1},
		},
		map[int64]dnsprovider.Provider{1: first},
	)

	var (
		presentedAccount int64
		presentedRecord  dnsprovider.Record
		cleanedRecord    dnsprovider.Record
	)
	provider.onPresented = func(accountID int64, record dnsprovider.Record) {
		presentedAccount = accountID
		presentedRecord = record
	}
	provider.onCleaned = func(record dnsprovider.Record) {
		cleanedRecord = record
	}

	record := dnsprovider.Record{
		Domain:  "example.com",
		Name:    "_acme-challenge.example.com",
		Type:    "TXT",
		Value:   "value",
		Token:   "token",
		KeyAuth: "key-auth",
	}
	if err := provider.PresentRecord(record); err != nil {
		t.Fatalf("PresentRecord error = %v", err)
	}
	if presentedAccount != 1 {
		t.Fatalf("onPresented account = %d, want 1", presentedAccount)
	}
	if presentedRecord.Name != record.Name || presentedRecord.Value != record.Value {
		t.Fatalf("onPresented record = %+v, want %+v", presentedRecord, record)
	}
	if len(first.presents) != 1 {
		t.Fatalf("writes = %d, want 1", len(first.presents))
	}

	if err := provider.CleanUpRecord(record); err != nil {
		t.Fatalf("CleanUpRecord error = %v", err)
	}
	if cleanedRecord.Name != record.Name || cleanedRecord.Value != record.Value {
		t.Fatalf("onCleaned record = %+v, want %+v", cleanedRecord, record)
	}
}

type failingPresentRecordProvider struct {
	fakeRecordProvider
}

func (p *failingPresentRecordProvider) PresentRecord(record dnsprovider.Record) error {
	p.presents = append(p.presents, record)
	return errors.New("present failed after write")
}

func TestRoutedDNSProviderTracksBeforeWriteFailure(t *testing.T) {
	// 写入可能已产生副作用后才报错，回调必须在写入前登记，供后续清理。
	failing := &failingPresentRecordProvider{}
	provider := newRecordTestProvider(
		map[string]model.DNSRoute{
			"example.com": {Domain: "example.com", DNSAccountID: 1},
		},
		map[int64]dnsprovider.Provider{1: failing},
	)

	tracked := false
	provider.onPresented = func(accountID int64, record dnsprovider.Record) {
		tracked = true
	}

	record := dnsprovider.Record{
		Domain: "example.com",
		Name:   "_acme-challenge.example.com",
		Type:   "TXT",
		Value:  "value",
	}
	if err := provider.PresentRecord(record); err == nil {
		t.Fatal("PresentRecord error = nil, want failure")
	}
	if !tracked {
		t.Fatal("onPresented was not called before the failed write")
	}
}

type failingCleanupRecordProvider struct {
	fakeRecordProvider
}

func (p *failingCleanupRecordProvider) CleanUpRecord(record dnsprovider.Record) error {
	p.cleanups = append(p.cleanups, record)
	return errors.New("cleanup failed")
}

func TestRoutedDNSProviderReportsCleanupFailure(t *testing.T) {
	failing := &failingCleanupRecordProvider{}
	provider := newRecordTestProvider(
		map[string]model.DNSRoute{
			"example.com": {Domain: "example.com", DNSAccountID: 1},
		},
		map[int64]dnsprovider.Provider{1: failing},
	)

	var (
		failedAccount int64
		cleaned       bool
	)
	provider.onCleaned = func(record dnsprovider.Record) { cleaned = true }
	provider.onCleanupFailed = func(accountID int64, record dnsprovider.Record, err error) {
		failedAccount = accountID
	}

	record := dnsprovider.Record{
		Domain: "example.com",
		Name:   "_acme-challenge.example.com",
		Type:   "TXT",
		Value:  "value",
	}
	if err := provider.PresentRecord(record); err != nil {
		t.Fatalf("PresentRecord error = %v", err)
	}
	if err := provider.CleanUpRecord(record); err == nil {
		t.Fatal("CleanUpRecord error = nil, want failure")
	}
	if cleaned {
		t.Fatal("onCleaned called for a failed cleanup")
	}
	if failedAccount != 1 {
		t.Fatalf("onCleanupFailed account = %d, want 1", failedAccount)
	}
}

func TestDNSCleanupBackoff(t *testing.T) {
	if got := dnsCleanupBackoff(0); got != time.Minute {
		t.Fatalf("dnsCleanupBackoff(0) = %s, want 1m", got)
	}
	if got := dnsCleanupBackoff(1); got != time.Minute {
		t.Fatalf("dnsCleanupBackoff(1) = %s, want 1m", got)
	}
	if got := dnsCleanupBackoff(2); got != 2*time.Minute {
		t.Fatalf("dnsCleanupBackoff(2) = %s, want 2m", got)
	}
	if got := dnsCleanupBackoff(100); got != dnsCleanupBackoffMax {
		t.Fatalf("dnsCleanupBackoff(100) = %s, want %s", got, dnsCleanupBackoffMax)
	}
}

// cleanupTestProvider 记录清理调用，用于验证持久化后的重试流程。
type cleanupTestProvider struct {
	mu       sync.Mutex
	cleanups int
}

func (p *cleanupTestProvider) Present(domain, token, keyAuth string) error { return nil }
func (p *cleanupTestProvider) CleanUp(domain, token, keyAuth string) error {
	p.mu.Lock()
	p.cleanups++
	p.mu.Unlock()
	return nil
}
func (p *cleanupTestProvider) PresentRecord(record dnsprovider.Record) error { return nil }
func (p *cleanupTestProvider) CleanUpRecord(record dnsprovider.Record) error {
	p.mu.Lock()
	p.cleanups++
	p.mu.Unlock()
	return nil
}

func (p *cleanupTestProvider) cleanupCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cleanups
}

type cleanupTestPlugin struct {
	provider *cleanupTestProvider
}

func (p *cleanupTestPlugin) ID() string            { return "test-dns-cleanup" }
func (p *cleanupTestPlugin) Aliases() []string     { return nil }
func (p *cleanupTestPlugin) Source() plugin.Source { return plugin.SourceBuiltin }
func (p *cleanupTestPlugin) New(map[string]string) (dnsprovider.Provider, error) {
	return p.provider, nil
}

var (
	cleanupPluginOnce     sync.Once
	cleanupPluginInstance = &cleanupTestProvider{}
)

func registerCleanupTestPlugin() {
	cleanupPluginOnce.Do(func() {
		plugin.RegisterDNS(&cleanupTestPlugin{provider: cleanupPluginInstance})
	})
}

func TestManagerPersistsAndProcessesDNSCleanupRecords(t *testing.T) {
	registerCleanupTestPlugin()
	m := newRegisterTestManager(t)
	account := &model.DNSAccount{Name: "cleanup", Provider: "test-dns-cleanup"}
	if err := m.Store.CreateDNSAccount(account); err != nil {
		t.Fatalf("CreateDNSAccount error = %v", err)
	}

	record := dnsprovider.Record{
		Domain:  "example.com",
		Name:    "_acme-challenge.example.com",
		Type:    "TXT",
		Value:   "value",
		Token:   "token",
		KeyAuth: "key-auth",
	}
	m.trackDNSPresentedRecord(11, 0, account.ID, record, "acme")

	records, err := m.Store.ListDNSCleanupRecordsByTask(11)
	if err != nil {
		t.Fatalf("ListDNSCleanupRecordsByTask error = %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("tracked records = %d, want 1", len(records))
	}
	if records[0].State != model.DNSCleanupStateActive || records[0].DNSAccountID != account.ID {
		t.Fatalf("tracked record = %+v", records[0])
	}

	if err := m.Store.MarkDNSCleanupRecordPending(records[0].ID, "", time.Now().UTC()); err != nil {
		t.Fatalf("MarkDNSCleanupRecordPending error = %v", err)
	}
	before := cleanupPluginInstance.cleanupCount()
	m.ProcessPendingDNSCleanup(time.Now().UTC())
	if got := cleanupPluginInstance.cleanupCount(); got != before+1 {
		t.Fatalf("cleanup calls = %d, want %d", got, before+1)
	}
	records, err = m.Store.ListDNSCleanupRecordsByTask(11)
	if err != nil {
		t.Fatalf("ListDNSCleanupRecordsByTask error = %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("records after cleanup = %d, want 0", len(records))
	}
}
