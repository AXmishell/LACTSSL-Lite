package api

import (
	"strings"
	"testing"
)

func TestAssetCacheControl(t *testing.T) {
	cases := []struct {
		name      string
		asset     string
		immutable bool
	}{
		{name: "hashed js", asset: "assets/index-DiwrgTda.js", immutable: true},
		{name: "hashed css", asset: "assets/index-R0JVHGWY.css", immutable: true},
		{name: "fixed favicon", asset: "favicon.svg"},
		{name: "fixed logo", asset: "logo.svg"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := assetCacheControl(tc.asset)
			if !strings.Contains(got, "max-age=7200") {
				t.Fatalf("assetCacheControl(%q) = %q, want 2h max-age", tc.asset, got)
			}
			if strings.Contains(got, "immutable") != tc.immutable {
				t.Fatalf("assetCacheControl(%q) = %q, immutable=%v", tc.asset, got, tc.immutable)
			}
		})
	}
}
