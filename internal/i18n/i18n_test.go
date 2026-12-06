package i18n

import (
	"strings"
	"testing"
)

func TestSM2NginxWarningKeysPresent(t *testing.T) {
	load()
	keys := []string{
		"log.deploy.sm2_nginx_required",
		"log.deploy.sm2_fallback_ecc_only",
		"log.deploy.sm2_fallback_ecc_only_manual",
		"deploy.success_sm2_warning",
		"deploy.success_sm2_fallback",
		"task.target_flow.sm2_nginx_required",
		"task.target_flow.sm2_fallback_ecc_only",
	}
	for _, locale := range Supported() {
		values, ok := catalogs[locale]
		if !ok {
			t.Fatalf("locale %s is not loaded", locale)
		}
		for _, key := range keys {
			if strings.TrimSpace(values[key]) == "" {
				t.Errorf("locale %s is missing key %s", locale, key)
			}
		}
	}
}

func TestSM2NginxWarningLogRendersPlaceholders(t *testing.T) {
	for _, locale := range Supported() {
		text := T(locale, "log.deploy.sm2_nginx_required", map[string]any{"node": "node-1", "account": "account-1"})
		if text == "log.deploy.sm2_nginx_required" {
			t.Errorf("locale %s did not translate log.deploy.sm2_nginx_required", locale)
		}
		if strings.Contains(text, "{node}") || strings.Contains(text, "{account}") {
			t.Errorf("locale %s did not render placeholders: %q", locale, text)
		}
		if !strings.Contains(text, "node-1") || !strings.Contains(text, "account-1") {
			t.Errorf("locale %s did not include placeholder values: %q", locale, text)
		}
	}
}
