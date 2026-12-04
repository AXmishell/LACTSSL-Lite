package i18n

import (
	"fmt"
	"strings"
	"testing"
)

func TestLookupReturnsKnownKey(t *testing.T) {
	text, ok := Lookup(EnUS, "service.url_blocked")
	if !ok {
		t.Fatal("Lookup(EnUS, service.url_blocked) = not found, want found")
	}
	if text == "" {
		t.Fatal("Lookup returned empty text for known key")
	}
	if !strings.Contains(text, "{url}") {
		t.Fatalf("Lookup text = %q, want it to contain {url}", text)
	}
}

func TestLookupFallsBackToDefault(t *testing.T) {
	// fr-FR 不是 SDK 注册的语言，应回退到默认的 zh-CN。
	text, ok := Lookup(Locale("fr-FR"), "service.url_blocked")
	if !ok || text == "" {
		t.Fatalf("Lookup fallback = (%q, %v), want non-empty text, true", text, ok)
	}
	if text == "service.url_blocked" {
		t.Fatalf("Lookup = key itself, want translated text")
	}
}

func TestLookupNewLocales(t *testing.T) {
	for _, locale := range []Locale{JaJP, RuRU, ZhTW} {
		text, ok := Lookup(locale, "service.url_blocked")
		if !ok || text == "" {
			t.Fatalf("Lookup(%s) = (%q, %v), want non-empty text, true", locale, text, ok)
		}
		if text == "service.url_blocked" {
			t.Fatalf("Lookup(%s) = key itself, want translated text", locale)
		}
	}
}

func TestNormalizeTraditionalChinese(t *testing.T) {
	for _, tag := range []string{"zh-Hant", "zh-TW", "zh-HK", "zh-MO", "zh_TW"} {
		if got := Normalize(tag); got != ZhTW {
			t.Fatalf("Normalize(%q) = %q, want %q", tag, got, ZhTW)
		}
	}
	if got := Normalize("ja"); got != JaJP {
		t.Fatalf("Normalize(ja) = %q, want %q", got, JaJP)
	}
	if got := Normalize("ru"); got != RuRU {
		t.Fatalf("Normalize(ru) = %q, want %q", got, RuRU)
	}
}

func TestParseAcceptLanguageTraditionalChinese(t *testing.T) {
	if got := ParseAcceptLanguage("zh-Hant,zh;q=0.9,en;q=0.8"); got != ZhTW {
		t.Fatalf("ParseAcceptLanguage = %q, want %q", got, ZhTW)
	}
}

func TestEncodeErrorWrapped(t *testing.T) {
	err := fmt.Errorf("wrap: %w", E("service.url_blocked", "url", "http://x"))
	text := EncodeError(err)
	if !strings.HasPrefix(text, messagePrefix) {
		t.Fatalf("EncodeError(wrapped) = %q, want prefix %q", text, messagePrefix)
	}
	key, params, ok := Decode(text)
	if !ok {
		t.Fatalf("Decode(%q) = not ok, want ok", text)
	}
	if key != "service.url_blocked" {
		t.Fatalf("Decode key = %q, want %q", key, "service.url_blocked")
	}
	if got := fmt.Sprint(params["url"]); got != "http://x" {
		t.Fatalf("Decode params[url] = %q, want %q", got, "http://x")
	}
}

func TestEncodeErrorPlain(t *testing.T) {
	err := fmt.Errorf("plain failure")
	if got := EncodeError(err); got != "plain failure" {
		t.Fatalf("EncodeError(plain) = %q, want %q", got, "plain failure")
	}
}
