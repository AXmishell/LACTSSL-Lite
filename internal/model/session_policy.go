package model

// 会话模式：multi 允许同一账户同时存在多个有效会话；single 只保留一个。
const (
	SessionModeMulti  = "multi"
	SessionModeSingle = "single"
)

// 会话 IP 策略：off 不校验；strict 绑定登录 IP；guarded 允许切换但检测并发 IP。
const (
	SessionIPPolicyOff     = "off"
	SessionIPPolicyStrict  = "strict"
	SessionIPPolicyGuarded = "guarded"
)

// SessionPolicy 是保存在 settings 表中的会话安全策略。
// session 模式与 IP 策略相互独立，ip_policy 同时表达 strict 与 guarded。
type SessionPolicy struct {
	Mode            string `json:"mode"`
	IPPolicy        string `json:"ip_policy"`
	IPWindowSeconds int    `json:"ip_window_seconds"`
	IPv6Prefix      int    `json:"ipv6_prefix"`
}

// DefaultSessionPolicy 返回默认策略：多会话、不校验 IP。
func DefaultSessionPolicy() SessionPolicy {
	return SessionPolicy{
		Mode:            SessionModeMulti,
		IPPolicy:        SessionIPPolicyOff,
		IPWindowSeconds: 300,
		IPv6Prefix:      64,
	}
}
