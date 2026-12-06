package acmeclient

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Challenge type identifiers used internally. The ACME wire format uses the
// hyphenated form; the compact forms are accepted for convenience.
const (
	challengeTypeDNS01  = "dns-01"
	challengeTypeHTTP01 = "http-01"

	// challengeCleanupTimeout bounds HTTP-01 cleanup when the obtain context
	// is already canceled. Cleanup must still run so a stale validation file
	// is not left behind.
	challengeCleanupTimeout = 30 * time.Second
)

// HTTP01Challenge 是一次 HTTP-01 写入所需的完整材料。
// TokenPath/TokenType 是零信 ZoTrus 等 CA 的扩展字段：TokenPath 是服务端
// 指定的验证文件路径，TokenType 为 HTTP 或 HTTPS。标准 ACME CA 不返回
// 这两个字段，TokenPath 为空时由 provider 使用标准
// /.well-known/acme-challenge/<token> 路径。
type HTTP01Challenge struct {
	Domain    string
	Token     string
	TokenPath string
	TokenType string
	KeyAuth   string
}

// HTTP01Provider is implemented by the service layer. It writes the key
// authorization to the target site and optionally removes it again.
type HTTP01Provider interface {
	Present(ctx context.Context, challenge HTTP01Challenge) error
	CleanUp(ctx context.Context, challenge HTTP01Challenge) error
}

// SetChallengeType selects the challenge type used for new orders. It accepts
// "dns01", "dns-01", "http01" and "http-01" (case-insensitive); any other
// value is rejected. The default is dns-01.
func (c *Client) SetChallengeType(challengeType string) error {
	normalized, err := normalizeChallengeType(challengeType)
	if err != nil {
		return err
	}

	c.challengeType = normalized

	return nil
}

// SetHTTP01Provider injects the presenter used for http-01 challenges.
func (c *Client) SetHTTP01Provider(p HTTP01Provider) error {
	if p == nil {
		return errors.New("acmeclient: HTTP-01 provider is nil")
	}

	c.http01 = p

	return nil
}

// normalizeChallengeType maps the accepted spellings onto the wire values.
func normalizeChallengeType(challengeType string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(challengeType)) {
	case "dns01", challengeTypeDNS01:
		return challengeTypeDNS01, nil
	case "http01", challengeTypeHTTP01:
		return challengeTypeHTTP01, nil
	default:
		return "", fmt.Errorf("acmeclient: unsupported challenge type %q (want dns01 or http01)", challengeType)
	}
}

// effectiveChallengeType returns the configured challenge type, defaulting to
// dns-01 for zero-value clients.
func (c *Client) effectiveChallengeType() string {
	if c.challengeType == "" {
		return challengeTypeDNS01
	}

	return c.challengeType
}

// cleanupContext returns ctx when it can still be used and otherwise falls
// back to a fresh context with a timeout, so cleanup always runs.
func cleanupContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil || ctx.Err() != nil {
		return context.WithTimeout(context.Background(), challengeCleanupTimeout)
	}

	return ctx, func() {}
}
