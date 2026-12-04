package dnsprovider

import (
	"testing"
	"time"
)

type fakeProvider struct {
	presented bool
	cleaned   bool
}

func (f *fakeProvider) Present(domain, token, keyAuth string) error {
	f.presented = true
	return nil
}

func (f *fakeProvider) CleanUp(domain, token, keyAuth string) error {
	f.cleaned = true
	return nil
}

func (f *fakeProvider) Timeout() (time.Duration, time.Duration) {
	return 90 * time.Second, 5 * time.Second
}

var (
	_ Provider        = (*fakeProvider)(nil)
	_ ProviderTimeout = (*fakeProvider)(nil)
)

func TestProviderAndTimeout(t *testing.T) {
	var provider Provider = &fakeProvider{}

	if err := provider.Present("example.com", "token", "keyAuth"); err != nil {
		t.Fatalf("Present() error = %v", err)
	}
	if err := provider.CleanUp("example.com", "token", "keyAuth"); err != nil {
		t.Fatalf("CleanUp() error = %v", err)
	}

	timed, ok := provider.(ProviderTimeout)
	if !ok {
		t.Fatal("provider does not implement ProviderTimeout")
	}

	timeout, interval := timed.Timeout()
	if timeout != 90*time.Second {
		t.Errorf("timeout = %v, want %v", timeout, 90*time.Second)
	}
	if interval != 5*time.Second {
		t.Errorf("interval = %v, want %v", interval, 5*time.Second)
	}
}
