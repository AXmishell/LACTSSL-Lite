package service

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"lactssl/internal/model"
)

// RateLimitIntelligentSettingKey 控制是否记录 CA 返回的 429 限流观测。
const RateLimitIntelligentSettingKey = "acme.rate_limit_intelligent"

// observedRateLimitPattern 解析 Let's Encrypt 风格的限流详情：
// "too many new orders (300) from this account in the last 3h0m0s".
// 只提取上限与窗口，具体作用域/指标由 classifyObservedRateLimit 判断。
var observedRateLimitPattern = regexp.MustCompile(`(?is)too many\s+.*?\((\d+)\).*?\bin the last\s+([0-9]+h[0-9]+m[0-9]+s)`)

// observeRateLimit 在智能维护开启时记录一次可解析的 429 观测。
// 解析失败或功能关闭时静默返回，不影响任务失败/重试流程。
func (m *Manager) observeRateLimit(caValue string, limited *RateLimitError) {
	if m == nil || m.Store == nil || limited == nil {
		return
	}
	enabled, _ := m.Store.GetSetting(RateLimitIntelligentSettingKey)
	if enabled != "1" {
		return
	}
	observation := parseRateLimitObservation(caValue, limited)
	if observation == nil {
		return
	}
	if err := m.Store.UpsertCARateLimitObservation(observation); err != nil {
		logger().Warn("记录 CA 限流观测失败", "ca", caValue, "error", SafeError(err))
		return
	}
	logger().Info("已记录 CA 限流观测", "ca", caValue, "metric", observation.Metric,
		"limit", observation.Limit, "window_seconds", observation.WindowSeconds)
}

// parseRateLimitObservation 从限流错误详情中提取可维护的观测值。
// 无法可靠识别上限、窗口或指标时返回 nil，避免写入噪音数据。
func parseRateLimitObservation(caValue string, limited *RateLimitError) *model.CARateLimitObservation {
	if limited == nil {
		return nil
	}
	detail := strings.TrimSpace(limited.Detail)
	matches := observedRateLimitPattern.FindStringSubmatch(detail)
	if len(matches) != 3 {
		return nil
	}
	limit, err := strconv.Atoi(matches[1])
	if err != nil || limit <= 0 {
		return nil
	}
	window, err := time.ParseDuration(matches[2])
	if err != nil || window <= 0 {
		return nil
	}
	scope, metric := classifyObservedRateLimit(strings.ToLower(detail))
	if metric == "" {
		return nil
	}
	retryAfter := int(time.Until(limited.RetryAt.UTC()).Seconds())
	if retryAfter < 0 {
		retryAfter = 0
	}
	if len(detail) > 1000 {
		detail = detail[:1000]
	}
	return &model.CARateLimitObservation{
		CAValue:           caValue,
		Scope:             scope,
		Metric:            metric,
		Limit:             limit,
		WindowSeconds:     int(window.Seconds()),
		RetryAfterSeconds: retryAfter,
		Detail:            detail,
		Status:            "pending",
		ObservedAt:        time.Now().UTC(),
	}
}

// classifyObservedRateLimit 把错误文本映射到实际限速表的 scope/metric。
// 只在能明确判断时返回，避免把未知配额写进维护表。
func classifyObservedRateLimit(detail string) (scope, metric string) {
	switch {
	case strings.Contains(detail, "new registration"):
		if strings.Contains(detail, "ipv6") {
			return "ipv6_48", "new_account"
		}
		return "ip", "new_account"
	case strings.Contains(detail, "new order"):
		return "account", "new_order"
	case strings.Contains(detail, "exact set of") && strings.Contains(detail, "certificate"):
		return "identifier", "exact_identifier_set"
	case strings.Contains(detail, "failed authorization"),
		strings.Contains(detail, "authorization failure"):
		return "identifier", "authz_failure"
	case strings.Contains(detail, "certificate"):
		return "registered_domain", "certificate"
	}
	return "", ""
}
