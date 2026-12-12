package api

import (
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"lactssl/internal/netutil"
	"lactssl/internal/store"
)

const (
	clientIPKey       = "client_ip"
	clientIPSourceKey = "client_ip_source"
	clientIPResultKey = "client_ip_result"
)

const (
	// clientIPTrustedHopsKey 是设置表中保存"信任代理层数"的键。
	clientIPTrustedHopsKey = "client.ip_trusted_hops"
	// defaultClientIPTrustedHops 默认信任一层代理，保持旧版取最右 XFF 的行为。
	defaultClientIPTrustedHops = 1
	// maxClientIPTrustedHops 与解析器的 XFF 段数上限保持一致。
	maxClientIPTrustedHops = 32
)

// clientIPOptions 返回当前保存的来源偏好、信任层数与输入上限。
func (s *Server) clientIPOptions() netutil.Options {
	opts := netutil.DefaultOptions()
	opts.Preferred = s.clientIPPreference()
	opts.TrustedHops = s.clientIPTrustedHops()
	return opts
}

// clientIPPreferenceKey 是设置表中保存“IP 地址获取方式”的键。
const clientIPPreferenceKey = "client.ip_preference"

// validClientIPPreferences 只允许设置页展示的来源。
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

// clientIPTrustedHops 返回当前保存的信任代理层数。首次读取时从设置表加载并缓存；
// 缺失或非法值回退默认值，越界值收敛到 0..maxClientIPTrustedHops。
func (s *Server) clientIPTrustedHops() int {
	if value, ok := s.clientIPHops.Load().(int); ok {
		return value
	}
	hops := defaultClientIPTrustedHops
	if s.Store != nil {
		if raw, err := s.Store.GetSetting(clientIPTrustedHopsKey); err == nil {
			if parsed, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil {
				hops = parsed
			}
		}
	}
	hops = normalizeClientIPTrustedHops(hops)
	s.clientIPHops.Store(hops)
	return hops
}

// setClientIPTrustedHops 在设置保存后立即更新进程内缓存。
func (s *Server) setClientIPTrustedHops(hops int) {
	s.clientIPHops.Store(normalizeClientIPTrustedHops(hops))
}

// normalizeClientIPTrustedHops 把越界层数收敛到允许范围。
func normalizeClientIPTrustedHops(hops int) int {
	if hops < 0 {
		return 0
	}
	if hops > maxClientIPTrustedHops {
		return maxClientIPTrustedHops
	}
	return hops
}

// clientIPChainJSON 把解析出的完整链路转换为接口响应，非法 IP 返回空字符串。
func (s *Server) clientIPChainJSON(c *gin.Context) []gin.H {
	chain := s.clientIPResult(c).Chain
	list := make([]gin.H, 0, len(chain))
	for _, hop := range chain {
		ip := ""
		if hop.IP.IsValid() {
			ip = hop.IP.String()
		}
		list = append(list, gin.H{
			"index":    hop.Index,
			"ip":       ip,
			"source":   string(hop.Source),
			"valid":    hop.Valid,
			"trusted":  hop.Trusted,
			"selected": hop.Selected,
		})
	}
	return list
}

// clientIPCandidates 返回设置页需要的各来源解析结果。
func (s *Server) clientIPCandidates(c *gin.Context) []netutil.Candidate {
	if c == nil {
		return nil
	}
	return netutil.DescribeCandidates(c.Request.RemoteAddr, c.Request.Header, s.clientIPOptions())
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
			"source":   string(candidate.Source),
			"ip":       ip,
			"selected": candidate.Selected,
		})
	}
	return list
}

func (s *Server) resolveClientIP() gin.HandlerFunc {
	return func(c *gin.Context) {
		result := netutil.Resolve(c.Request.RemoteAddr, c.Request.Header, s.clientIPOptions())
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
	result := netutil.Resolve(c.Request.RemoteAddr, c.Request.Header, s.clientIPOptions())
	if !result.IP.IsValid() {
		return ""
	}
	return result.IP.String()
}

// addLog 写入一条操作日志，并记录当前请求的客户端 IP、请求 ID 与操作者。
// 后台任务没有 HTTP 请求上下文，应继续使用 Store.AddExecutionLogKey。
func (s *Server) addLog(c *gin.Context, source string, refID int64, level, key string, params map[string]any) {
	var actorID int64
	if user := getUser(c); user != nil {
		actorID = user.ID
	}
	requestID := c.GetString(requestIDKey)
	_ = s.Store.AddOperationLog(store.OperationLogInput{
		ActorType: "user",
		ActorID:   actorID,
		Source:    source,
		RefType:   source,
		RefID:     refID,
		Level:     level,
		Action:    key,
		Result:    logResult(level),
		Key:       key,
		Params:    params,
		IP:        s.clientIP(c),
		RequestID: requestID,
		TraceID:   requestID,
	})
}

// logResult 把日志级别映射为操作结果，未明确的级别留空。
func logResult(level string) string {
	switch level {
	case "success":
		return "success"
	case "error":
		return "failure"
	}
	return ""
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
	return netutil.Resolve(c.Request.RemoteAddr, c.Request.Header, s.clientIPOptions())
}
