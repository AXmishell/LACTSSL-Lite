package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lactssl/internal/i18n"
	"lactssl/internal/model"
)

// issueSession 签发令牌、登记服务端会话并写入会话 Cookie。
func (s *Server) issueSession(c *gin.Context, user *model.User) (time.Time, error) {
	return s.issueSessionStrong(c, user, false)
}

// issueSessionStrong 签发会话，并记录该会话是否通过通行密钥完成强认证。
func (s *Server) issueSessionStrong(c *gin.Context, user *model.User, strong bool) (time.Time, error) {
	token, expire, id, err := s.Auth.IssueSession(user)
	if err != nil {
		return time.Time{}, err
	}
	now := time.Now().UTC()
	policy := s.loadSessionPolicy()
	clientIP := s.clientIP(c)
	if policy.IPPolicy != model.SessionIPPolicyOff {
		clientIP = normalizeSessionIP(clientIP, policy.IPv6Prefix)
		if clientIP == "" {
			// 策略开启却无法确定客户端 IP 时拒绝签发，避免创建无法绑定 IP 的会话。
			return time.Time{}, i18n.E("api.error.session_policy_invalid")
		}
	}
	session := &model.Session{
		ID:         id,
		UserID:     user.ID,
		IP:         clientIP,
		LoginIP:    clientIP,
		UserAgent:  c.Request.UserAgent(),
		StrongAuth: strong,
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  expire.UTC(),
	}
	if policy.Mode == model.SessionModeSingle {
		revoked, err := s.Store.CreateSessionExclusive(session)
		if err != nil {
			return time.Time{}, err
		}
		if revoked > 0 {
			s.Store.AddLogKey("auth", user.ID, "info", "log.auth.sessions_replaced",
				map[string]any{"count": revoked})
		}
	} else if err := s.Store.CreateSession(session); err != nil {
		return time.Time{}, err
	}
	s.setSessionCookie(c, token, expire)
	s.setCSRFCookie(c, token, expire)
	// 登录响应也补发设备标识，覆盖直接调用接口、未经过门禁入口的客户端。
	s.ensureDeviceCookie(c)
	return expire, nil
}

// currentSessionID 返回认证中间件写入的当前会话 ID。
func currentSessionID(c *gin.Context) string {
	value, _ := c.Get("session_id")
	id, _ := value.(string)
	return id
}

// sessionStrongAuth 表示当前会话是否通过通行密钥完成了强认证。
// 该状态仅用于展示和审计，敏感操作只依赖有效的登录会话。
func sessionStrongAuth(c *gin.Context) bool {
	value, exists := c.Get("session_strong_auth")
	if !exists {
		return false
	}
	strong, _ := value.(bool)
	return strong
}

// listSessions 返回当前账户的所有活跃会话。
func (s *Server) listSessions(c *gin.Context) {
	user := getUser(c)
	items, err := s.Store.ListSessions(user.ID, time.Now().UTC())
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	current := currentSessionID(c)
	for i := range items {
		items[i].Current = items[i].ID == current
	}
	ok(c, items)
}

// revokeSession 撤销指定会话，使其令牌立即失效。
func (s *Server) revokeSession(c *gin.Context) {
	user := getUser(c)
	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		failKey(c, http.StatusBadRequest, "api.error.invalid_id")
		return
	}
	if id == currentSessionID(c) {
		failKey(c, http.StatusBadRequest, "api.error.cannot_revoke_current")
		return
	}
	found, err := s.Store.RevokeSession(user.ID, id, "manual")
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if !found {
		failKey(c, http.StatusNotFound, "api.error.session_not_found")
		return
	}
	s.Store.AddLogKey("auth", user.ID, "info", "log.auth.session_revoked", nil)
	ok(c, gin.H{"ok": true})
}

// revokeOtherSessions 撤销除当前会话外的所有会话。
func (s *Server) revokeOtherSessions(c *gin.Context) {
	user := getUser(c)
	count, err := s.Store.RevokeOtherSessions(user.ID, currentSessionID(c), "manual")
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if count > 0 {
		s.Store.AddLogKey("auth", user.ID, "info", "log.auth.sessions_revoked", map[string]any{"count": count})
	}
	ok(c, gin.H{"revoked": count})
}
