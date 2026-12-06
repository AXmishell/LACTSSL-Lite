// Package zotrusacme implements the ZoTrus (零信) ACME extensions separately
// from the generic ACME client. ZoTrus uses non-standard order extensions:
// identifier.challengeType selects the validation method, and authorization
// challenges carry tokenPath/tokenType fields for HTTP and DNS validation.
package zotrusacme

import (
	"context"
	"crypto"
	"net/http"
	"net/url"
	"strings"
	"time"

	"lactssl/internal/acme/compat"
	"lactssl/internal/acme/main"
	acmeapi "lactssl/internal/acme/main/api"
)

const (
	userAgent = "LACTSSL-Lite/1.0"

	ChallengeDNS01  = "dns-01"
	ChallengeHTTP01 = "http-01"
)

// Challenge is a ZoTrus challenge with its extended fields normalized into
// absolute URLs and a domain identifier.
type Challenge struct {
	Domain           string
	Type             string
	URL              string
	Status           string
	Token            string
	TokenPath        string
	TokenType        string
	AuthorizationURL string
	Error            string
}

// Authorization is an ACME authorization for one domain.
type Authorization struct {
	Status     string
	Domain     string
	Wildcard   bool
	Challenges []Challenge
}

// Order is a ZoTrus order.
type Order struct {
	URL            string
	Status         string
	Expires        string
	Authorizations []string
	Finalize       string
	Certificate    string
	Error          *acme.ProblemDetails
}

// Client is a thin ZoTrus ACME protocol client. Account registration and EAB
// stay in the service layer; the client only uses an already registered
// account key and account URL.
type Client struct {
	core *acmeapi.Core
}

// NewClient creates a client for the ZoTrus directory and account.
func NewClient(ctx context.Context, directoryURL string, accountKey crypto.PrivateKey, accountURI string) (*Client, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	httpClient, _ := acmecompat.NewHTTPClient(&http.Client{Timeout: 60 * time.Second})
	core, err := acmeapi.NewWithContext(ctx, httpClient, userAgent, directoryURL, strings.TrimSpace(accountURI), accountKey)
	if err != nil {
		return nil, err
	}
	return &Client{core: core}, nil
}

// NewOrder creates an order and sets identifier.challengeType to the requested
// validation method ("dns-01" or "http-01").
func (c *Client) NewOrder(ctx context.Context, domains []string, challengeType string) (*Order, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	extended, err := c.core.Orders.NewWithOptions(domains, &acmeapi.OrderOptions{ChallengeType: challengeType})
	if err != nil {
		return nil, err
	}
	return c.toOrder(extended), nil
}

// Order fetches the current order state.
func (c *Client) Order(orderURL string) (*Order, error) {
	extended, err := c.core.Orders.Get(orderURL)
	if err != nil {
		return nil, err
	}
	return c.toOrder(extended), nil
}

// Authorization fetches an authorization and converts its challenges.
func (c *Client) Authorization(authzURL string) (*Authorization, error) {
	authz, err := c.core.Authorizations.Get(authzURL)
	if err != nil {
		return nil, err
	}
	domain := normalizeDomain(authz.Identifier.Value)
	out := &Authorization{
		Status:   authz.Status,
		Domain:   domain,
		Wildcard: authz.Wildcard,
	}
	for _, challenge := range authz.Challenges {
		out.Challenges = append(out.Challenges, Challenge{
			Domain:           domain,
			Type:             challenge.Type,
			URL:              ResolveURL(authzURL, challenge.URL),
			Status:           challenge.Status,
			Token:            challenge.Token,
			TokenPath:        strings.TrimSpace(challenge.TokenPath),
			TokenType:        strings.TrimSpace(challenge.TokenType),
			AuthorizationURL: authzURL,
			Error:            problemText(challenge.Error),
		})
	}
	return out, nil
}

// GetChallenge fetches a single challenge resource. It is used when an
// authorization omits the ZoTrus tokenPath/tokenType extensions.
func (c *Client) GetChallenge(challengeURL string) (*Challenge, error) {
	challenge, err := c.core.Challenges.Get(challengeURL)
	if err != nil {
		return nil, err
	}
	return &Challenge{
		Type:      challenge.Type,
		URL:       challengeURL,
		Status:    challenge.Status,
		Token:     challenge.Token,
		TokenPath: strings.TrimSpace(challenge.TokenPath),
		TokenType: strings.TrimSpace(challenge.TokenType),
		Error:     problemText(challenge.Error),
	}, nil
}

// SubmitChallenge tells ZoTrus that the validation material is ready.
func (c *Client) SubmitChallenge(challengeURL string) error {
	_, err := c.core.Challenges.New(challengeURL)
	return err
}

// KeyAuthorization returns the standard ACME key authorization for a token.
// Standard ZoTrus orders use token + account-key thumbprint, while explicit
// tokenPath orders follow SM2cerBot and write the token itself.
func (c *Client) KeyAuthorization(token string) (string, error) {
	return c.core.GetKeyAuthorization(token)
}

// Finalize submits the CSR to the order finalize URL.
func (c *Client) Finalize(finalizeURL string, csrDER []byte) (*Order, error) {
	extended, err := c.core.Orders.UpdateForCSR(finalizeURL, csrDER)
	if err != nil {
		return nil, err
	}
	return c.toOrder(extended), nil
}

// DownloadCertificate downloads the certificate chain for certURL.
func (c *Client) DownloadCertificate(certURL string) ([]byte, []byte, error) {
	return c.core.Certificates.Get(certURL, true)
}

func (c *Client) toOrder(extended acme.ExtendedOrder) *Order {
	base := extended.Location
	return &Order{
		URL:            base,
		Status:         extended.Status,
		Expires:        extended.Expires,
		Authorizations: ResolveURLs(base, extended.Authorizations),
		Finalize:       ResolveURL(base, extended.Finalize),
		Certificate:    ResolveURL(base, extended.Certificate),
		Error:          extended.Error,
	}
}

func ResolveURLs(base string, values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, ResolveURL(base, value))
	}
	return out
}

func ResolveURL(base, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	parsed, err := url.Parse(ref)
	if err != nil {
		return ref
	}
	if parsed.IsAbs() {
		return ref
	}
	baseURL, err := url.Parse(strings.TrimSpace(base))
	if err != nil || baseURL == nil {
		return ref
	}
	return baseURL.ResolveReference(parsed).String()
}

func normalizeDomain(value string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), ".")), "*.")
}

func problemText(problem *acme.ProblemDetails) string {
	if problem == nil {
		return ""
	}
	if strings.TrimSpace(problem.Detail) != "" {
		return problem.Detail
	}
	return problem.Error()
}
