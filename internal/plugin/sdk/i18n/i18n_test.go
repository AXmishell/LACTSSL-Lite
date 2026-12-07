package i18n

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
)

func TestEncodeDecodeRoundTrip(t *testing.T) {
	params := map[string]any{"domain": "example.com", "count": float64(2)}
	encoded := Encode("task.error.target_flow_selection_invalid", params)
	if encoded != `@@i18n:{"key":"task.error.target_flow_selection_invalid","params":{"count":2,"domain":"example.com"}}` {
		t.Fatalf("Encode = %q", encoded)
	}

	key, gotParams, ok := Decode(encoded)
	if !ok {
		t.Fatal("Decode ok = false")
	}
	if key != "task.error.target_flow_selection_invalid" {
		t.Fatalf("Decode key = %q", key)
	}
	if !reflect.DeepEqual(gotParams, params) {
		t.Fatalf("Decode params = %#v, want %#v", gotParams, params)
	}
}

func TestEncodeWithoutParams(t *testing.T) {
	encoded := Encode("api.ok.saved", nil)
	key, params, ok := Decode(encoded)
	if !ok || key != "api.ok.saved" || params != nil {
		t.Fatalf("round trip = (%q, %#v, %v)", key, params, ok)
	}
}

func TestDecodeRejectsInvalidInput(t *testing.T) {
	cases := []string{
		"",
		"plain text",
		"@@i18n:",
		"@@i18n:not-json",
		`@@i18n:{"params":{"x":1}}`,
	}
	for _, text := range cases {
		if key, params, ok := Decode(text); ok || key != "" || params != nil {
			t.Errorf("Decode(%q) = (%q, %#v, %v), want empty result", text, key, params, ok)
		}
	}
}

func TestError(t *testing.T) {
	var nilErr *Error
	if nilErr.Error() != "" {
		t.Fatalf("nil Error() = %q", nilErr.Error())
	}

	withKey := &Error{Key: "service.url_blocked", Params: map[string]any{"url": "http://x"}}
	if withKey.Error() != "service.url_blocked" {
		t.Fatalf("Error() = %q, want key", withKey.Error())
	}
	if key, params := withKey.LocalizedMessage(); key != "service.url_blocked" || params["url"] != "http://x" {
		t.Fatalf("LocalizedMessage() = (%q, %#v)", key, params)
	}

	withRaw := &Error{Key: "ignored.key", Raw: "raw failure"}
	if withRaw.Error() != "raw failure" {
		t.Fatalf("Error() = %q, want raw", withRaw.Error())
	}
}

func TestEF(t *testing.T) {
	err := EF("connect %s: %v", "db", errors.New("timeout"))
	var localized *Error
	if !errors.As(err, &localized) {
		t.Fatal("errors.As did not find *Error")
	}
	if localized.Key != "" || localized.Raw != "connect db: timeout" {
		t.Fatalf("EF() = %#v", localized)
	}
}

func TestEncodeErrorAndErrorText(t *testing.T) {
	if got := EncodeError(nil); got != "" {
		t.Fatalf("EncodeError(nil) = %q", got)
	}

	encoded := EncodeError(E("task.error.flow_mode_unsupported", "mode", "beta"))
	key, params, ok := Decode(encoded)
	if !ok || key != "task.error.flow_mode_unsupported" || params["mode"] != "beta" {
		t.Fatalf("EncodeError round trip = (%q, %#v, %v)", key, params, ok)
	}

	if got := EncodeError(EF("plain failure")); got != "plain failure" {
		t.Fatalf("EncodeError(raw) = %q", got)
	}

	if got := ErrorText(EnUS, nil); got != "" {
		t.Fatalf("ErrorText(nil) = %q", got)
	}
	if got := ErrorText(ZhCN, E("service.url_invalid", "url", "x")); got != "service.url_invalid" {
		t.Fatalf("ErrorText(key) = %q", got)
	}
	if got := ErrorText(ZhCN, EF("raw failure")); got != "raw failure" {
		t.Fatalf("ErrorText(raw) = %q", got)
	}
	if got := ErrorText(ZhCN, fmt.Errorf("wrapped: %w", E("service.url_invalid"))); got != "service.url_invalid" {
		t.Fatalf("ErrorText(wrapped) = %q", got)
	}
	if got := ErrorText(ZhCN, errors.New("plain")); got != "plain" {
		t.Fatalf("ErrorText(plain) = %q", got)
	}
}

func TestFormat(t *testing.T) {
	text := "domain {domain}, count {count}, keep {unknown}"
	got := Format(text, map[string]any{"domain": "example.com", "count": 3})
	want := "domain example.com, count 3, keep {unknown}"
	if got != want {
		t.Fatalf("Format() = %q, want %q", got, want)
	}
	if got := Format("no placeholders", nil); got != "no placeholders" {
		t.Fatalf("Format(no placeholders) = %q", got)
	}
}
