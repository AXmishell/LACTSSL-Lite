package service

import (
	"testing"
	"time"
)

func TestParseRateLimitObservation(t *testing.T) {
	limited := &RateLimitError{
		RetryAt: time.Now().UTC().Add(30 * time.Minute),
		Detail:  "too many new orders (300) from this account in the last 3h0m0s, retry after 2026-12-03 12:00:00 UTC.",
	}
	observation := parseRateLimitObservation("letsencrypt", limited)
	if observation == nil {
		t.Fatal("应解析出观测值")
	}
	if observation.Scope != "account" || observation.Metric != "new_order" {
		t.Fatalf("分类错误: %+v", observation)
	}
	if observation.Limit != 300 || observation.WindowSeconds != 10800 {
		t.Fatalf("数值错误: %+v", observation)
	}
}

func TestParseRateLimitObservationExactSet(t *testing.T) {
	limited := &RateLimitError{
		RetryAt: time.Now().UTC().Add(time.Hour),
		Detail:  "too many certificates (5) already issued for this exact set of domains in the last 168h0m0s: example.com",
	}
	observation := parseRateLimitObservation("letsencrypt", limited)
	if observation == nil {
		t.Fatal("应解析出相同标识符集合观测值")
	}
	if observation.Scope != "identifier" || observation.Metric != "exact_identifier_set" {
		t.Fatalf("分类错误: %+v", observation)
	}
	if observation.Limit != 5 || observation.WindowSeconds != 604800 {
		t.Fatalf("数值错误: %+v", observation)
	}
}

func TestParseRateLimitObservationIgnoresUnknownDetail(t *testing.T) {
	cases := []string{
		"",
		"rate limited, retry after 2026-12-03 12:00:00 UTC",
		"too many requests (10) in the last 3h0m0s",
		"too many new orders (300) without a window",
	}
	for _, detail := range cases {
		if got := parseRateLimitObservation("letsencrypt", &RateLimitError{Detail: detail}); got != nil {
			t.Errorf("detail %q 不应生成观测值: %+v", detail, got)
		}
	}
}
