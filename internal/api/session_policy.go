package api

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lactssl/internal/i18n"
	"lactssl/internal/model"
)

// settings 表中保存会话安全策略的键。这些配置属于运行期安全策略，
// 与需要进程重启的 config.yaml 分开管理。
const (
	sessionPolicyModeKey     = "security.session.mode"
	sessionPolicyIPPolicyKey = "security.session.ip_policy"
	sessionPolicyWindowKey   = "security.session.ip_window_seconds"
	sessionPolicyPrefixKey   = "security.session.ipv6_prefix"

	sessionPolicyWindowMin = 30
	sessionPolicyWindowMax = 86400
	sessionPolicyPrefixMin = 32
	sessionPolicyPrefixMax = 128
)

// 会话撤销原因。写入 sessions.revoked_reason，便于区分不同强制退出场景。
const (
	sessionRevokedReplaced     = "replaced"
	sessionRevokedIPChanged    = "ip_changed"
	sessionRevokedConcurrentIP = "concurrent_ip"
)

// loadSessionPolicy 从 settings 读取会话策略；缺失或非法时回退默认值。
func (s *Server) loadSessionPolicy() model.SessionPolicy {
	policy := model.DefaultSessionPolicy()
	if value, err := s.Store.GetSetting(sessionPolicyModeKey); err == nil {
		if value = strings.TrimSpace(value); value != "" {
			policy.Mode = value
		}
	}
	if value, err := s.Store.GetSetting(sessionPolicyIPPolicyKey); err == nil {
		if value = strings.TrimSpace(value); value != "" {
			policy.IPPolicy = value
		}
	}
	if value, err := s.Store.GetSetting(sessionPolicyWindowKey); err == nil {
		if value = strings.TrimSpace(value); value != "" {
			if seconds, err := strconv.Atoi(value); err == nil {
				policy.IPWindowSeconds = seconds
			}
		}
	}
	if value, err := s.Store.GetSetting(sessionPolicyPrefixKey); err == nil {
		if value = strings.TrimSpace(value); value != "" {
			if prefix, err := strconv.Atoi(value); err == nil {
				policy.IPv6Prefix = prefix
			}
		}
	}
	return normalizeSessionPolicy(policy)
}

// normalizeSessionPolicy 补齐空值并把数值裁剪到合法范围。
func normalizeSessionPolicy(policy model.SessionPolicy) model.SessionPolicy {
	defaults := model.DefaultSessionPolicy()
	switch strings.TrimSpace(policy.Mode) {
	case model.SessionModeMulti:
		policy.Mode = model.SessionModeMulti
	case model.SessionModeSingle:
		policy.Mode = model.SessionModeSingle
	default:
		policy.Mode = defaults.Mode
	}
	switch strings.TrimSpace(policy.IPPolicy) {
	case model.SessionIPPolicyOff:
		policy.IPPolicy = model.SessionIPPolicyOff
	case model.SessionIPPolicyStrict:
		policy.IPPolicy = model.SessionIPPolicyStrict
	case model.SessionIPPolicyGuarded:
		policy.IPPolicy = model.SessionIPPolicyGuarded
	default:
		policy.IPPolicy = defaults.IPPolicy
	}
	if policy.IPWindowSeconds == 0 {
		policy.IPWindowSeconds = defaults.IPWindowSeconds
	}
	if policy.IPWindowSeconds < sessionPolicyWindowMin {
		policy.IPWindowSeconds = sessionPolicyWindowMin
	}
	if policy.IPWindowSeconds > sessionPolicyWindowMax {
		policy.IPWindowSeconds = sessionPolicyWindowMax
	}
	if policy.IPv6Prefix == 0 {
		policy.IPv6Prefix = defaults.IPv6Prefix
	}
	if policy.IPv6Prefix < sessionPolicyPrefixMin {
		policy.IPv6Prefix = sessionPolicyPrefixMin
	}
	if policy.IPv6Prefix > sessionPolicyPrefixMax {
		policy.IPv6Prefix = sessionPolicyPrefixMax
	}
	return policy
}

// validateSessionPolicy 校验显式提交的策略值。空值表示沿用默认值，
// 数值 0 视为未提交，交给规范化阶段补齐。
func validateSessionPolicy(policy model.SessionPolicy) error {
	switch strings.TrimSpace(policy.Mode) {
	case "", model.SessionModeMulti, model.SessionModeSingle:
	default:
		return i18n.E("api.error.session_policy_invalid")
	}
	switch strings.TrimSpace(policy.IPPolicy) {
	case "", model.SessionIPPolicyOff, model.SessionIPPolicyStrict, model.SessionIPPolicyGuarded:
	default:
		return i18n.E("api.error.session_policy_invalid")
	}
	if policy.IPWindowSeconds != 0 && (policy.IPWindowSeconds < sessionPolicyWindowMin || policy.IPWindowSeconds > sessionPolicyWindowMax) {
		return i18n.E("api.error.session_window_invalid",
			"min", sessionPolicyWindowMin, "max", sessionPolicyWindowMax)
	}
	if policy.IPv6Prefix != 0 && (policy.IPv6Prefix < sessionPolicyPrefixMin || policy.IPv6Prefix > sessionPolicyPrefixMax) {
		return i18n.E("api.error.session_ipv6_prefix_invalid",
			"min", sessionPolicyPrefixMin, "max", sessionPolicyPrefixMax)
	}
	return nil
}

// normalizeSessionIP 规范化客户端 IP：
//   - IPv4 保持精确地址；
//   - IPv4-mapped IPv6 先 Unmap 为 IPv4；
//   - IPv6 去掉 zone 后按配置前缀掩码，避免同一网段轮换地址绕过策略；
//   - 解析失败时返回 TrimSpace 后的原值，由调用方按字符串比较处理。
func normalizeSessionIP(raw string, ipv6Prefix int) string {
	text := strings.TrimSpace(raw)
	if text == "" {
		return ""
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return text
	}
	if addr.Is4In6() {
		return addr.Unmap().String()
	}
	if addr.Is4() {
		return addr.String()
	}
	if ipv6Prefix < sessionPolicyPrefixMin || ipv6Prefix > sessionPolicyPrefixMax {
		ipv6Prefix = model.DefaultSessionPolicy().IPv6Prefix
	}
	addr = addr.WithZone("")
	prefix, err := addr.Prefix(ipv6Prefix)
	if err != nil {
		return text
	}
	return prefix.Addr().String()
}

// sessionRevokedError 把撤销原因映射为对外错误。
func sessionRevokedError(reason string) error {
	switch reason {
	case sessionRevokedReplaced:
		return errSessionReplaced
	case sessionRevokedIPChanged:
		return errSessionIPChanged
	case sessionRevokedConcurrentIP:
		return errSessionConcurrentIP
	default:
		return errSessionInvalid
	}
}

// revokeConcurrentSession 撤销会话并写入并发 IP 日志。
func (s *Server) revokeConcurrentSession(session *model.Session, currentIP, requestIP string) error {
	if _, err := s.Store.RevokeSession(session.UserID, session.ID, sessionRevokedConcurrentIP); err != nil {
		return err
	}
	s.Store.AddLogKey("auth", session.UserID, "warning", "log.auth.session_ip_concurrent",
		map[string]any{"ip": currentIP, "new_ip": requestIP})
	return errSessionConcurrentIP
}

// checkSessionIP 按会话策略校验当前请求 IP，必要时撤销会话或更新绑定。
func (s *Server) checkSessionIP(c *gin.Context, session *model.Session, policy model.SessionPolicy, now time.Time) error {
	if policy.IPPolicy == model.SessionIPPolicyOff {
		return nil
	}
	requestIP := normalizeSessionIP(s.clientIP(c), policy.IPv6Prefix)
	if requestIP == "" {
		// 策略开启但无法解析客户端 IP 时 fail closed，避免绕过绑定。
		return errSessionInvalid
	}
	if strings.TrimSpace(session.IP) == "" {
		// 旧会话没有记录 IP：先绑定当前 IP 再放行，保持升级兼容。
		if err := s.Store.RebindSessionIP(session.ID, requestIP, now); err != nil {
			return err
		}
		session.IP = requestIP
		session.LoginIP = requestIP
		session.PreviousIP = ""
		session.IPSwitchedAt = nil
		return nil
	}
	// 会话中保存的 IP 可能来自旧版本或旧前缀配置，比较前先按当前策略规范化。
	storedIP := normalizeSessionIP(session.IP, policy.IPv6Prefix)
	if storedIP == requestIP {
		return nil
	}

	switch policy.IPPolicy {
	case model.SessionIPPolicyStrict:
		if _, err := s.Store.RevokeSession(session.UserID, session.ID, sessionRevokedIPChanged); err != nil {
			return err
		}
		s.Store.AddLogKey("auth", session.UserID, "warning", "log.auth.session_ip_changed",
			map[string]any{"ip": storedIP, "new_ip": requestIP})
		return errSessionIPChanged

	case model.SessionIPPolicyGuarded:
		window := time.Duration(policy.IPWindowSeconds) * time.Second
		previousIP := normalizeSessionIP(session.PreviousIP, policy.IPv6Prefix)
		inWindow := session.IPSwitchedAt != nil && now.Sub(*session.IPSwitchedAt) <= window
		if inWindow && previousIP != "" {
			// 切换窗口内旧 IP 再次出现，判定为多个客户端并发使用同一会话。
			if requestIP == previousIP {
				return s.revokeConcurrentSession(session, storedIP, requestIP)
			}
			// 窗口内出现第三个 IP 同样视为并发。
			return s.revokeConcurrentSession(session, storedIP, requestIP)
		}

		oldIP := session.IP
		switched, err := s.Store.SwitchSessionIP(session.ID, oldIP, requestIP, now)
		if err != nil {
			return err
		}
		if !switched {
			// 并发请求已经改写过会话状态：重新读取后按最新状态判断。
			latest, err := s.Store.GetSession(session.ID)
			if err != nil {
				return err
			}
			if latest.RevokedAt != nil {
				return sessionRevokedError(latest.RevokedReason)
			}
			if normalizeSessionIP(latest.IP, policy.IPv6Prefix) == requestIP {
				return nil
			}
			return s.revokeConcurrentSession(latest, latest.IP, requestIP)
		}
		s.Store.AddLogKey("auth", session.UserID, "info", "log.auth.session_ip_switched",
			map[string]any{"ip": storedIP, "new_ip": requestIP})
		session.IP = requestIP
		session.PreviousIP = oldIP
		switchedAt := now
		session.IPSwitchedAt = &switchedAt
		return nil

	default:
		return nil
	}
}

// applySessionPolicy 在保存策略后立即作用于当前会话。
func (s *Server) applySessionPolicy(c *gin.Context, policy model.SessionPolicy) {
	now := time.Now().UTC()
	user := getUser(c)
	currentID := currentSessionID(c)
	if user != nil && currentID != "" {
		if policy.Mode == model.SessionModeSingle {
			if count, err := s.Store.RevokeOtherSessions(user.ID, currentID, sessionRevokedReplaced); err == nil && count > 0 {
				s.Store.AddLogKey("auth", user.ID, "info", "log.auth.sessions_replaced",
					map[string]any{"count": count})
			}
		}
		if policy.IPPolicy != model.SessionIPPolicyOff {
			if ip := normalizeSessionIP(s.clientIP(c), policy.IPv6Prefix); ip != "" {
				_ = s.Store.RebindSessionIP(currentID, ip, now)
			}
		}
	}
	refID := int64(0)
	if user != nil {
		refID = user.ID
	}
	s.Store.AddLogKey("auth", refID, "info", "log.auth.session_policy_changed", nil)
}
