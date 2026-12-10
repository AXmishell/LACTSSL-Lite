package api

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
)

// errPublicURLUnavailable 表示未配置固定的对外访问地址，无法安全生成绝对链接。
var errPublicURLUnavailable = errors.New("public url is not configured")

// publicURLSettingKey 保存设置页填写的对外访问地址。
// 迁移后这是唯一来源；config.yaml 中的旧值只在首次升级时导入。
const publicURLSettingKey = "security.public_url"

// resolvedPublicURL 返回当前生效的对外访问地址。
// 未配置时返回空字符串，由调用方决定是否按请求 Host 推导。
func (s *Server) resolvedPublicURL() string {
	if s.Store == nil {
		return ""
	}
	value, err := s.Store.GetSetting(publicURLSettingKey)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(value)
}

// suggestedPublicURL 按当前请求推导对外访问地址，供设置页在未配置时自动填入。
// 这里只用于表单默认值，不会直接参与邮件链接等安全敏感场景。
func (s *Server) suggestedPublicURL(c *gin.Context) string {
	if c == nil || c.Request == nil {
		return ""
	}
	host := strings.TrimSpace(c.Request.Host)
	if !validPublicHost(host) {
		return ""
	}
	scheme := "http"
	if c.Request.TLS != nil || strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + host
}

// publicURLForSettings 返回设置页展示的值与来源：
// settings 表示已通过设置页保存；auto 表示尚未配置，值是按当前请求 Host 推导出的默认值。
func (s *Server) publicURLForSettings(c *gin.Context) (value, source string, editable bool) {
	if s.Store != nil {
		if stored, err := s.Store.GetSetting(publicURLSettingKey); err == nil {
			if stored = strings.TrimSpace(stored); stored != "" {
				return stored, "settings", true
			}
		}
	}
	return s.suggestedPublicURL(c), "auto", true
}

// publicBaseURL 返回用于邮件等绝对链接的基地址。
// 唯一来源是 public_url；未配置时直接失败，不再按请求 Host 推导，
// 避免攻击者通过伪造 Host 或 X-Forwarded-Host 把密码重置链接指向自己的域名。
func (s *Server) publicBaseURL() (string, error) {
	if value := s.resolvedPublicURL(); value != "" {
		return value, nil
	}
	return "", errPublicURLUnavailable
}

// isLoopbackRemoteAddr 判断请求是否来自本机回环地址。
func isLoopbackRemoteAddr(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		host = strings.TrimSpace(remoteAddr)
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// isLoopbackHost 判断 Host 是否为 localhost 或回环 IP，避免本机请求被伪造的 Host 利用。
func isLoopbackHost(host string) bool {
	parsed, err := url.Parse("//" + host)
	if err != nil {
		return false
	}
	name := strings.ToLower(strings.Trim(parsed.Hostname(), "[]"))
	if name == "localhost" {
		return true
	}
	ip := net.ParseIP(name)
	return ip != nil && ip.IsLoopback()
}

// validPublicHost 校验 Host 头只包含合法的主机名或 IP，可选带端口。
func validPublicHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if strings.ContainsAny(host, "/\\@ \t\r\n") {
		return false
	}
	parsed, err := url.Parse("//" + host)
	if err != nil || parsed.Host != host || parsed.Hostname() == "" || parsed.User != nil {
		return false
	}
	if port := parsed.Port(); port != "" {
		value, err := strconv.Atoi(port)
		if err != nil || value < 1 || value > 65535 {
			return false
		}
	}
	return true
}
