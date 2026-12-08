package api

import (
	"crypto/tls"
	"strings"

	"github.com/gin-gonic/gin"

	"lactssl/internal/netutil"
)

const (
	clientIPKey       = "client_ip"
	clientIPSourceKey = "client_ip_source"
	clientIPResultKey = "client_ip_result"
)

// trustedProxies 返回预编译的可信代理集合。
// 配置非法时安全降级为空集合，并保留错误供诊断接口展示。
func (s *Server) trustedProxies() netutil.TrustedSet {
	s.trustedOnce.Do(func() {
		set, err := netutil.CompileTrusted(s.TrustedProxies)
		if err != nil {
			s.trustedErr = err
			s.logger().Warn("可信代理配置无效，已禁用代理头信任", "error", err)
			return
		}
		s.trustedSet = set
	})
	return s.trustedSet
}

// resolveClientIP 在每个请求开始时解析一次客户端 IP，后续统一从上下文读取。
func (s *Server) clientIPOptions(c *gin.Context) netutil.Options {
	opts := netutil.DefaultOptions()
	opts.EnableForwarded = true
	opts.Cloudflare = strings.EqualFold(strings.TrimSpace(s.ClientIPMode), "cloudflare")
	opts.Preferred = s.clientIPPreference()
	if c != nil {
		opts.PeerVerified = peerVerifiedByMTLS(c.Request.TLS)
	}
	return opts
}

// clientIPPreferenceKey 是设置表中保存“IP 地址获取方式”的键。
const clientIPPreferenceKey = "client.ip_preference"

// validClientIPPreferences 只允许设置页展示的安全来源；实际生效仍要求对端可信。
var validClientIPPreferences = map[string]bool{
	string(netutil.SourceAuto):          true,
	string(netutil.SourceXForwardedFor): true,
	string(netutil.SourceXRealIP):       true,
	string(netutil.SourceRemote):        true,
}

// normalizeClientIPPreference 规范化来源偏好；未知值统一回退 auto。
func normalizeClientIPPreference(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" {
		return string(netutil.SourceAuto)
	}
	if !validClientIPPreferences[value] {
		return string(netutil.SourceAuto)
	}
	return value
}

// clientIPPreference 返回当前保存的来源偏好。首次读取时从设置表加载并缓存。
func (s *Server) clientIPPreference() netutil.Source {
	raw := ""
	if value, ok := s.clientIPPref.Load().(string); ok {
		raw = value
	} else {
		if s.Store != nil {
			raw, _ = s.Store.GetSetting(clientIPPreferenceKey)
		}
		s.clientIPPref.Store(raw)
	}
	switch normalizeClientIPPreference(raw) {
	case string(netutil.SourceXForwardedFor):
		return netutil.SourceXForwardedFor
	case string(netutil.SourceXRealIP):
		return netutil.SourceXRealIP
	case string(netutil.SourceRemote):
		return netutil.SourceRemote
	default:
		return netutil.SourceAuto
	}
}

// setClientIPPreference 在设置保存后立即更新进程内缓存。
func (s *Server) setClientIPPreference(raw string) {
	s.clientIPPref.Store(normalizeClientIPPreference(raw))
}

// clientIPCandidates 返回设置页需要的各来源解析结果。
func (s *Server) clientIPCandidates(c *gin.Context) []netutil.Candidate {
	if c == nil {
		return nil
	}
	return netutil.DescribeCandidates(c.Request.RemoteAddr, c.Request.Header, s.trustedProxies(), s.clientIPOptions(c))
}

// clientIPCandidatesJSON 把候选结果转换为接口响应，IP 为空时返回空字符串。
func (s *Server) clientIPCandidatesJSON(c *gin.Context) []gin.H {
	candidates := s.clientIPCandidates(c)
	list := make([]gin.H, 0, len(candidates))
	for _, candidate := range candidates {
		ip := ""
		if candidate.IP.IsValid() {
			ip = candidate.IP.String()
		}
		list = append(list, gin.H{
			"source":    string(candidate.Source),
			"ip":        ip,
			"available": candidate.Available,
			"selected":  candidate.Selected,
			"reason":    candidate.Reason,
		})
	}
	return list
}

func peerVerifiedByMTLS(state *tls.ConnectionState) bool {
	return state != nil && len(state.VerifiedChains) > 0
}

// isTrustedRequest 表示当前请求来自可信代理：TCP 对端在列表中，或 mTLS 代理身份已验证。
func (s *Server) isTrustedRequest(c *gin.Context) bool {
	if c == nil {
		return false
	}
	if peerVerifiedByMTLS(c.Request.TLS) {
		return true
	}
	return s.isTrustedProxy(c.Request.RemoteAddr)
}

func (s *Server) resolveClientIP() gin.HandlerFunc {
	return func(c *gin.Context) {
		result := netutil.ResolveWithOptions(c.Request.RemoteAddr, c.Request.Header, s.trustedProxies(), s.clientIPOptions(c))
		c.Set(clientIPResultKey, result)
		if result.IP.IsValid() {
			c.Set(clientIPKey, result.IP.String())
		} else {
			c.Set(clientIPKey, "")
		}
		c.Set(clientIPSourceKey, string(result.Source))
		c.Next()
	}
}

// clientIP 返回当前请求的最终客户端 IP。未经过中间件时按当前配置即时解析。
func (s *Server) clientIP(c *gin.Context) string {
	if c == nil {
		return ""
	}
	if value, ok := c.Get(clientIPKey); ok {
		if ip, ok := value.(string); ok {
			return ip
		}
	}
	result := netutil.ResolveWithOptions(c.Request.RemoteAddr, c.Request.Header, s.trustedProxies(), s.clientIPOptions(c))
	if !result.IP.IsValid() {
		return ""
	}
	return result.IP.String()
}

// clientIPResult 返回包含来源与告警的完整解析结果。
func (s *Server) clientIPResult(c *gin.Context) netutil.Result {
	if c == nil {
		return netutil.Result{}
	}
	if value, ok := c.Get(clientIPResultKey); ok {
		if result, ok := value.(netutil.Result); ok {
			return result
		}
	}
	return netutil.ResolveWithOptions(c.Request.RemoteAddr, c.Request.Header, s.trustedProxies(), s.clientIPOptions(c))
}
