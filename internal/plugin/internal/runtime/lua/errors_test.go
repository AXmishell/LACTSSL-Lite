package luaplugin

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	sdk "lactssl/pluginsdk/i18n"
)

func TestErrorTextLocalized(t *testing.T) {
	text := errorText(sdk.E("service.url_blocked", "url", "http://example.com"))
	if !strings.HasPrefix(text, "@@i18n:") {
		t.Fatalf("errorText() = %q, want @@i18n: prefix", text)
	}
	key, params, ok := sdk.Decode(text)
	if !ok {
		t.Fatalf("sdk.Decode(%q) failed", text)
	}
	if key != "service.url_blocked" {
		t.Fatalf("key = %q, want service.url_blocked", key)
	}
	if params["url"] != "http://example.com" {
		t.Fatalf("params[url] = %v, want http://example.com", params["url"])
	}
}

func TestErrorTextPlain(t *testing.T) {
	err := errors.New("plain failure")
	if got := errorText(err); got != "plain failure" {
		t.Fatalf("errorText() = %q, want plain failure", got)
	}
}

func TestErrorTextWrapped(t *testing.T) {
	err := fmt.Errorf("wrap: %w", sdk.E("service.url_blocked", "url", "http://example.com"))
	text := errorText(err)
	key, params, ok := sdk.Decode(text)
	if !ok {
		t.Fatalf("errorText() = %q, want encoded i18n message", text)
	}
	if key != "service.url_blocked" {
		t.Fatalf("key = %q, want service.url_blocked", key)
	}
	if params["url"] != "http://example.com" {
		t.Fatalf("params[url] = %v, want http://example.com", params["url"])
	}
}
