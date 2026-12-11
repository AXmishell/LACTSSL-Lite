// Package acmeclient implements the high level ACME v2 client used by the
// service layer.
//
// It implements the ACME v2 operations LACTSSL needs: account registration
// (including External Account Binding), DNS-01 and HTTP-01 challenge handling
// and certificate issuance.
package acmeclient

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"lactssl/internal/acme/main"
	"lactssl/internal/acme/main/api"
	"lactssl/internal/certcrypto"
	"lactssl/internal/plugin/sdk/outbound"
)

const (
	defaultPropagationTimeout   = 180 * time.Second
	defaultPropagationInterval  = 2 * time.Second
	defaultChallengePollTimeout = 5 * time.Minute
	defaultChallengeRetryAfter  = 5 * time.Second
	defaultOrderPollTimeout     = 5 * time.Minute
	defaultOrderPollInterval    = 2 * time.Second
	maxOrderPollInterval        = 10 * time.Second
	dnsQueryTimeout             = 5 * time.Second
	maxCNAMEChain               = 10
)

// Registration is the result of registering an ACME account.
type Registration struct {
	Account acme.Account
	URI     string
}

// Certificate is the result of a certificate issuance.
type Certificate struct {
	Domain            string
	CertURL           string
	CertStableURL     string
	PrivateKey        []byte
	Certificate       []byte
	IssuerCertificate []byte
	CSR               []byte
}

// Client is a high level ACME v2 client.
type Client struct {
	core    *api.Core
	keyType certcrypto.KeyType

	// provider is kept for ProviderTimeout lookups; writer is the generic
	// record interface used for dns-01 challenges.
	provider Provider
	writer   RecordWriter

	// challengeType selects between dns-01 (default when empty) and http-01;
	// http01 is the presenter used for http-01 challenges.
	challengeType string
	http01        HTTP01Provider

	// Hooks used to keep the client testable. They are never nil for clients
	// created with NewClient.
	now         func() time.Time
	sleep       func(ctx context.Context, d time.Duration) error
	lookupCNAME func(ctx context.Context, name string) (string, error)
	lookupTXT   func(ctx context.Context, name string) ([]string, error)
}

// NewClient creates an ACME client for the directory at caDirURL.
//
// The directory is fetched immediately by api.New, so an unreachable or
// non-ACME endpoint fails here instead of during the first issuance.
func NewClient(httpClient *http.Client, userAgent, caDirURL string, key crypto.PrivateKey, keyType certcrypto.KeyType) (*Client, error) {
	return NewClientWithContext(context.Background(), httpClient, userAgent, caDirURL, key, keyType)
}

// NewClientWithContext is NewClient bound to ctx. The directory fetch and all
// subsequent HTTP requests performed by the client are canceled when ctx is
// canceled. A nil ctx is treated as context.Background().
func NewClientWithContext(ctx context.Context, httpClient *http.Client, userAgent, caDirURL string, key crypto.PrivateKey, keyType certcrypto.KeyType) (*Client, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	core, err := api.NewWithContext(ctx, httpClient, userAgent, caDirURL, "", key)
	if err != nil {
		return nil, fmt.Errorf("create ACME client for %q: %w", caDirURL, err)
	}

	return &Client{
		core:    core,
		keyType: keyType,
		now:     time.Now,
		sleep:   sleepContext,
		lookupCNAME: func(ctx context.Context, name string) (string, error) {
			return net.DefaultResolver.LookupCNAME(ctx, name)
		},
		lookupTXT: func(ctx context.Context, name string) ([]string, error) {
			return net.DefaultResolver.LookupTXT(ctx, name)
		},
	}, nil
}

// SetDNS01Provider configures the DNS provider used for dns-01 challenges.
//
// Providers that implement RecordWriter receive the full dns-01
// record (name, type and TXT value computed by the ACME client). Legacy
// providers are wrapped so they keep receiving Present(domain, token, keyAuth).
func (c *Client) SetDNS01Provider(p Provider) error {
	if p == nil {
		return errors.New("acmeclient: DNS-01 provider is nil")
	}

	c.provider = p

	if writer, ok := p.(RecordWriter); ok {
		c.writer = writer
	} else {
		c.writer = legacyRecordWriter{provider: p}
	}

	return nil
}

// legacyRecordWriter adapts a Provider to RecordWriter.
type legacyRecordWriter struct {
	provider Provider
}

func (w legacyRecordWriter) PresentRecord(record Record) error {
	return w.provider.Present(record.Domain, record.Token, record.KeyAuth)
}

func (w legacyRecordWriter) CleanUpRecord(record Record) error {
	return w.provider.CleanUp(record.Domain, record.Token, record.KeyAuth)
}

// Register creates (or looks up) an ACME account without External Account
// Binding.
func (c *Client) Register(email string) (*Registration, error) {
	return c.RegisterContext(context.Background(), email)
}

// RegisterContext is Register bound to ctx. Because the underlying HTTP client
// is already context-bound when created with NewClientWithContext, the passed
// ctx is primarily a cancellation check here; a nil ctx is treated as
// context.Background().
func (c *Client) RegisterContext(ctx context.Context, email string) (*Registration, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	account := newAccount(email)

	return c.finishRegistration(c.core.Accounts.New(account))
}

// RegisterWithExternalAccountBinding creates (or looks up) an ACME account
// bound to an external account identified by kid and hmacEncoded.
func (c *Client) RegisterWithExternalAccountBinding(email, kid, hmacEncoded string) (*Registration, error) {
	return c.RegisterWithExternalAccountBindingContext(context.Background(), email, kid, hmacEncoded)
}

// RegisterWithExternalAccountBindingContext is
// RegisterWithExternalAccountBinding bound to ctx. A nil ctx is treated as
// context.Background().
func (c *Client) RegisterWithExternalAccountBindingContext(ctx context.Context, email, kid, hmacEncoded string) (*Registration, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	kid = strings.TrimSpace(kid)
	if kid == "" {
		return nil, errors.New("acmeclient: external account binding kid is empty")
	}

	hmac := normalizeEABKey(hmacEncoded)
	if hmac == "" {
		return nil, errors.New("acmeclient: external account binding hmac key is empty")
	}

	account := newAccount(email)

	return c.finishRegistration(c.core.Accounts.NewEAB(account, kid, hmac))
}

func newAccount(email string) acme.Account {
	account := acme.Account{TermsOfServiceAgreed: true}

	if email = strings.TrimSpace(email); email != "" {
		account.Contact = []string{"mailto:" + email}
	}

	return account
}

func (c *Client) finishRegistration(ext acme.ExtendedAccount, err error) (*Registration, error) {
	if err != nil && !isExistingAccountError(err, ext.Location) {
		return nil, fmt.Errorf("register ACME account: %w", err)
	}

	uri := strings.TrimSpace(ext.Location)
	if uri == "" {
		return nil, errors.New("register ACME account: server response is missing the Location header")
	}

	c.core.SetKID(uri)

	return &Registration{Account: ext.Account, URI: uri}, nil
}

// isExistingAccountError reports whether err represents the "account already
// exists" responses (HTTP 200 or 409) that are treated as success.
func isExistingAccountError(err error, location string) bool {
	if err == nil || location == "" {
		return false
	}

	var problem *acme.ProblemDetails
	if !errors.As(err, &problem) {
		return false
	}

	return problem.HTTPStatus == http.StatusOK || problem.HTTPStatus == http.StatusConflict
}

// normalizeEABKey converts an HMAC key to the unpadded base64url form expected
// by the ACME API. It tolerates padded base64url and standard base64 input.
func normalizeEABKey(value string) string {
	value = strings.Join(strings.Fields(value), "")
	value = strings.ReplaceAll(value, "+", "-")
	value = strings.ReplaceAll(value, "/", "_")

	return strings.TrimRight(value, "=")
}

// Obtain orders and downloads a certificate for the given domains.
func (c *Client) Obtain(domains []string) (*Certificate, error) {
	return c.ObtainContext(context.Background(), domains)
}

// ObtainContext orders and downloads a certificate for the given domains,
// aborting when ctx is canceled. A nil ctx is treated as context.Background().
func (c *Client) ObtainContext(ctx context.Context, domains []string) (*Certificate, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sanitized, err := sanitizeDomains(domains)
	if err != nil {
		return nil, err
	}

	// HTTP-01 需要把 challengeType 扩展随标识符一起发送：零信 ZoTrus
	// 依赖该字段选择验证方式，标准 ACME 服务端会忽略它。DNS-01 仍沿用
	// 原有订单创建路径，保证其它 CA 的请求体不变。
	var orderOptions *api.OrderOptions
	if c.effectiveChallengeType() == challengeTypeHTTP01 {
		orderOptions = &api.OrderOptions{ChallengeType: challengeTypeHTTP01}
	}
	order, err := c.core.Orders.NewWithOptions(sanitized, orderOptions)
	if err != nil {
		return nil, fmt.Errorf("create ACME order: %w", err)
	}

	if order.Location == "" {
		return nil, errors.New("create ACME order: server response is missing the order URL")
	}

	if order.Status == acme.StatusInvalid {
		if orderErr := order.Err(); orderErr != nil {
			return nil, fmt.Errorf("create ACME order: order is invalid: %w", orderErr)
		}

		return nil, errors.New("create ACME order: order is invalid")
	}

	acmeLogger().Info("ACME 订单创建成功",
		"layer", "client",
		"order_url", order.Location,
		"domains", strings.Join(sanitized, ","),
		"status", order.Status,
	)

	var presented []presentedRecord
	defer func() {
		for _, record := range presented {
			c.cleanupPresented(ctx, record)
		}
	}()

	// A new-order response must not already be valid: in that case the
	// certificate belongs to a private key we never generated and cannot use.
	if order.Status == acme.StatusValid {
		return nil, errors.New("create ACME order: server returned an already-valid order without a reusable private key")
	}

	if order.Finalize == "" {
		return nil, errors.New("create ACME order: server response is missing the finalize URL")
	}

	pending, err := c.presentChallenges(ctx, order.Authorizations, &presented)
	if err != nil {
		return nil, err
	}

	// Wait for the TXT records to become visible. This is best effort:
	// a slow local resolver must not prevent the CA from validating.
	// HTTP-01 challenges are written synchronously by Present and need no
	// DNS propagation wait.
	for _, record := range presented {
		if record.kind != challengeTypeDNS01 {
			continue
		}
		_ = c.waitForPropagation(ctx, record.dns.Name, record.dns.Value)
	}

	if err := c.submitChallenges(ctx, pending); err != nil {
		return nil, err
	}

	if err := c.waitForAuthorizations(ctx, pending); err != nil {
		return nil, err
	}

	certKey, err := certcrypto.GeneratePrivateKey(c.keyType)
	if err != nil {
		return nil, fmt.Errorf("generate certificate private key: %w", err)
	}

	san := certificateSAN(order.Identifiers, sanitized)

	commonName := ""
	if len(sanitized[0]) <= 64 {
		commonName = sanitized[0]
	}

	csrDER, err := certcrypto.CreateCSR(certKey, certcrypto.CSROptions{
		Domain: commonName,
		SAN:    san,
	})
	if err != nil {
		return nil, fmt.Errorf("create certificate signing request: %w", err)
	}

	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	if csrPEM == nil {
		return nil, errors.New("encode certificate signing request: empty PEM output")
	}

	finalized, finalizeErr := c.core.Orders.UpdateForCSR(order.Finalize, csrDER)
	if finalizeErr != nil {
		return nil, fmt.Errorf("finalize ACME order: %w", finalizeErr)
	}

	acmeLogger().Info("ACME 订单已提交 CSR",
		"layer", "client",
		"order_url", order.Location,
	)

	current, err := c.waitForOrder(ctx, finalized, order.Location)
	if err != nil {
		return nil, err
	}

	certificateURL := current.Certificate
	if certificateURL == "" {
		return nil, errors.New("issuance failed: the valid order does not contain a certificate URL")
	}

	certPEM, issuerPEM, err := c.core.Certificates.Get(certificateURL, true)
	if err != nil {
		return nil, fmt.Errorf("download certificate: %w", err)
	}

	if len(certPEM) == 0 {
		return nil, errors.New("download certificate: CA returned an empty certificate")
	}

	acmeLogger().Info("ACME 证书下载成功",
		"layer", "client",
		"cert_url", certificateURL,
		"bytes", len(certPEM),
		"chain_len", certificateChainLength(certPEM),
	)

	privateKeyPEM := certcrypto.PEMEncode(certKey)
	if len(privateKeyPEM) == 0 {
		return nil, fmt.Errorf("encode certificate private key: unsupported key type %q", string(c.keyType))
	}

	return &Certificate{
		Domain:            sanitized[0],
		CertURL:           certificateURL,
		CertStableURL:     certificateURL,
		PrivateKey:        privateKeyPEM,
		Certificate:       certPEM,
		IssuerCertificate: issuerPEM,
		CSR:               csrPEM,
	}, nil
}

// presentedRecord is a challenge written for an authorization. Cleanup reuses
// the exact data that was presented: dns holds a published DNS record for
// dns-01, while http-01 carries the values handed to the HTTP01Provider.
type presentedRecord struct {
	kind      string
	dns       Record
	domain    string
	token     string
	tokenPath string
	tokenType string
	keyAuth   string
}

// http01Presentation 把 ACME challenge 转换为 provider 请求。
// 零信 ZoTrus 的扩展由 internal/acme/zotrus 独立处理；通用客户端固定使用
// 标准 ACME 的 token + keyAuthorization 语义。
func http01Presentation(domain string, challenge acme.Challenge, keyAuth string) HTTP01Challenge {
	return HTTP01Challenge{
		Domain:    domain,
		Token:     challenge.Token,
		TokenPath: strings.TrimSpace(challenge.TokenPath),
		TokenType: strings.TrimSpace(challenge.TokenType),
		KeyAuth:   keyAuth,
	}
}

// cleanupRecord removes a presented challenge. Failures are logged instead of
// discarded so a leaked challenge record can still be investigated.
func (c *Client) cleanupRecord(ctx context.Context, record presentedRecord) {
	switch record.kind {
	case challengeTypeHTTP01:
		if c.http01 == nil {
			return
		}

		if err := c.http01.CleanUp(ctx, HTTP01Challenge{
			Domain:    record.domain,
			Token:     record.token,
			TokenPath: record.tokenPath,
			TokenType: record.tokenType,
			KeyAuth:   record.keyAuth,
		}); err != nil {
			acmeLogger().Warn("清理 HTTP-01 挑战文件失败",
				"layer", "client",
				"domain", record.domain,
				"error", outbound.SafeError(err),
			)
		}
	default:
		if c.writer == nil {
			return
		}

		if err := c.writer.CleanUpRecord(record.dns); err != nil {
			acmeLogger().Warn("清理 DNS-01 挑战记录失败",
				"layer", "client",
				"record_name", record.dns.Name,
				"record_type", record.dns.Type,
				"error", outbound.SafeError(err),
			)
		}
	}
}

// cleanupPresented cleans up a single presented challenge, falling back to a
// fresh bounded context when ctx is canceled.
func (c *Client) cleanupPresented(ctx context.Context, record presentedRecord) {
	cleanupCtx, cancel := cleanupContext(ctx)
	defer cancel()

	c.cleanupRecord(cleanupCtx, record)
}

type challengeTask struct {
	authzURL      string
	challengeURL  string
	domain        string
	wildcard      bool
	token         string
	keyAuth       string
	challengeType string
	retryAfter    time.Duration
}

// presentChallenges fetches the pending authorizations, presents every
// challenge and returns the challenges that must be submitted. The challenge
// type (dns-01 or http-01) is selected by SetChallengeType.
func (c *Client) presentChallenges(ctx context.Context, authzURLs []string, presented *[]presentedRecord) ([]*challengeTask, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	challengeType := c.effectiveChallengeType()

	tasks := make([]*challengeTask, 0, len(authzURLs))
	// Some CAs reuse a token for multiple authorizations (for example
	// wildcard and base domain). Present and clean up each record only once.
	presentedRecords := make(map[string]struct{}, len(authzURLs))

	for _, authzURL := range authzURLs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		authz, err := c.core.Authorizations.Get(authzURL)
		if err != nil {
			return nil, fmt.Errorf("get authorization %s: %w", authzURL, err)
		}

		acmeLogger().Debug("获取 ACME 授权信息",
			"layer", "client",
			"domain", authz.Identifier.Value,
			"authz_url", authzURL,
			"status", authz.Status,
		)

		if authz.Status == acme.StatusValid {
			continue
		}

		if authz.Status == acme.StatusInvalid {
			return nil, authorizationError(authz, authz.Identifier.Value)
		}

		wildcard := isWildcardAuthorization(authz)
		if challengeType == challengeTypeHTTP01 && wildcard {
			return nil, fmt.Errorf("http-01 challenge is not supported for wildcard authorization %s", authz.Identifier.Value)
		}

		challenge, ok := findChallenge(authz.Challenges, challengeType)
		if !ok {
			return nil, fmt.Errorf("authorization for %s does not offer a %s challenge", authz.Identifier.Value, challengeType)
		}

		if challenge.URL == "" {
			return nil, fmt.Errorf("%s challenge for %s is missing its URL", challengeType, authz.Identifier.Value)
		}

		keyAuth, err := c.core.GetKeyAuthorization(challenge.Token)
		if err != nil {
			return nil, fmt.Errorf("compute key authorization for %s: %w", authz.Identifier.Value, err)
		}

		switch challengeType {
		case challengeTypeHTTP01:
			if c.http01 == nil {
				return nil, errors.New("http-01 provider is not configured")
			}

			presentKey := authz.Identifier.Value + "\x00" + challenge.Token
			if _, exists := presentedRecords[presentKey]; !exists {
				presentation := http01Presentation(authz.Identifier.Value, challenge, keyAuth)
				if err := c.http01.Present(ctx, presentation); err != nil {
					// The provider may have written the file before failing,
					// so clean it up right away. It is intentionally not added
					// to presented to avoid cleaning it twice.
					c.cleanupPresented(ctx, presentedRecord{
						kind:      challengeTypeHTTP01,
						domain:    presentation.Domain,
						token:     presentation.Token,
						tokenPath: presentation.TokenPath,
						tokenType: presentation.TokenType,
						keyAuth:   presentation.KeyAuth,
					})
					return nil, fmt.Errorf("present http-01 challenge for %s: %w", authz.Identifier.Value, err)
				}
				presentedRecords[presentKey] = struct{}{}

				acmeLogger().Info("HTTP-01 挑战文件写入成功: "+challengeLogDomain(authz.Identifier.Value, wildcard),
					"layer", "client",
					"domain", authz.Identifier.Value,
					"wildcard", wildcard,
					"authz_url", authzURL,
					"token", challenge.Token,
					"token_path", presentation.TokenPath,
					"token_type", presentation.TokenType,
				)

				*presented = append(*presented, presentedRecord{
					kind:      challengeTypeHTTP01,
					domain:    presentation.Domain,
					token:     presentation.Token,
					tokenPath: presentation.TokenPath,
					tokenType: presentation.TokenType,
					keyAuth:   presentation.KeyAuth,
				})
			}
		default:
			if c.writer == nil {
				return nil, errors.New("dns-01 provider is not configured")
			}

			record := Record{
				Domain:  authz.Identifier.Value,
				Name:    dns01RecordName(authz.Identifier.Value),
				Type:    "TXT",
				Value:   dns01TXTValue(keyAuth),
				Token:   challenge.Token,
				KeyAuth: keyAuth,
			}

			presentKey := record.Name + "\x00" + record.Value
			if _, exists := presentedRecords[presentKey]; !exists {
				if err := c.writer.PresentRecord(record); err != nil {
					// The provider may have created the record before failing, so
					// clean it up right away. It is intentionally not added to
					// presented to avoid cleaning it twice.
					c.cleanupPresented(ctx, presentedRecord{kind: challengeTypeDNS01, dns: record})
					return nil, fmt.Errorf("present dns-01 challenge for %s: %w", authz.Identifier.Value, err)
				}
				presentedRecords[presentKey] = struct{}{}

				acmeLogger().Info("DNS-01 挑战记录写入成功: "+challengeLogDomain(authz.Identifier.Value, wildcard),
					"layer", "client",
					"domain", authz.Identifier.Value,
					"wildcard", wildcard,
					"authz_url", authzURL,
					"record_name", record.Name,
					"record_type", record.Type,
				)

				*presented = append(*presented, presentedRecord{kind: challengeTypeDNS01, dns: record})
			}
		}

		tasks = append(tasks, &challengeTask{
			authzURL:      authzURL,
			challengeURL:  challenge.URL,
			domain:        authz.Identifier.Value,
			wildcard:      wildcard,
			token:         challenge.Token,
			keyAuth:       keyAuth,
			challengeType: challengeType,
		})
	}

	return tasks, nil
}

func findChallenge(challenges []acme.Challenge, challengeType string) (acme.Challenge, bool) {
	for _, challenge := range challenges {
		if challenge.Type == challengeType {
			return challenge, true
		}
	}

	return acme.Challenge{}, false
}

// isWildcardAuthorization reports whether authz covers a wildcard identifier.
// Servers mark it with the wildcard flag; the "*." prefix is also checked
// because some CAs echo the wildcard in the identifier value.
func isWildcardAuthorization(authz acme.Authorization) bool {
	return authz.Wildcard || strings.HasPrefix(authz.Identifier.Value, "*.")
}

// challengeLogDomain formats an authorization identifier for log messages,
// prefixing wildcard authorizations with "*.". The prefix is added only once
// because some CAs already echo it in the identifier value.
func challengeLogDomain(domain string, wildcard bool) string {
	if !wildcard || strings.HasPrefix(domain, "*.") {
		return domain
	}

	return "*." + domain
}

// dns01TXTValue returns the TXT record value for a dns-01 key authorization:
// base64url(SHA-256(keyAuthorization)).
func dns01TXTValue(keyAuth string) string {
	sum := sha256.Sum256([]byte(keyAuth))

	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// submitChallenges asks the CA to validate each challenge.
func (c *Client) submitChallenges(ctx context.Context, tasks []*challengeTask) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	for _, task := range tasks {
		if err := ctx.Err(); err != nil {
			return err
		}
		challenge, err := c.core.Challenges.New(task.challengeURL)
		if err != nil {
			return fmt.Errorf("submit %s challenge for %s: %w", task.challengeType, task.domain, err)
		}

		task.retryAfter = c.retryAfter(challenge.RetryAfter, defaultChallengeRetryAfter)

		acmeLogger().Info("ACME 挑战提交成功: "+challengeLogDomain(task.domain, task.wildcard),
			"layer", "client",
			"domain", task.domain,
			"wildcard", task.wildcard,
			"authz_url", task.authzURL,
			"challenge_type", task.challengeType,
			"retry_after", task.retryAfter,
		)
	}

	return nil
}

// waitForAuthorizations polls the authorizations until every challenge is
// valid or one of them fails.
func (c *Client) waitForAuthorizations(ctx context.Context, tasks []*challengeTask) error {
	for _, task := range tasks {
		if err := c.waitForAuthorization(ctx, task); err != nil {
			return err
		}
	}

	return nil
}

func (c *Client) waitForAuthorization(ctx context.Context, task *challengeTask) error {
	retryAfter := task.retryAfter
	if retryAfter <= 0 {
		retryAfter = defaultChallengeRetryAfter
	}

	deadline := c.now().Add(defaultChallengePollTimeout)

	attempt := 0
	for {
		attempt++

		authz, err := c.core.Authorizations.Get(task.authzURL)
		if err != nil {
			return fmt.Errorf("poll authorization for %s: %w", task.domain, err)
		}

		switch authz.Status {
		case acme.StatusValid:
			acmeLogger().Info("ACME 授权验证通过: "+challengeLogDomain(task.domain, task.wildcard),
				"layer", "client",
				"domain", task.domain,
				"wildcard", task.wildcard,
				"authz_url", task.authzURL,
			)

			return nil
		case acme.StatusInvalid, acme.StatusDeactivated, acme.StatusExpired, acme.StatusRevoked:
			authzErr := authorizationError(authz, task.domain)

			acmeLogger().Warn("ACME 授权验证失败",
				"layer", "client",
				"domain", task.domain,
				"status", authz.Status,
				"error", outbound.SafeError(authzErr),
			)

			return authzErr
		}

		remaining := deadline.Sub(c.now())
		if remaining <= 0 {
			return fmt.Errorf("timeout waiting for authorization for %s", task.domain)
		}

		wait := retryAfter
		if wait > remaining {
			wait = remaining
		}

		acmeLogger().Debug("轮询 ACME 授权状态",
			"layer", "client",
			"attempt", attempt,
			"status", authz.Status,
			"wait", wait,
		)

		if err := c.sleep(ctx, wait); err != nil {
			return fmt.Errorf("wait for authorization for %s: %w", task.domain, err)
		}
	}
}

// authorizationError converts a failed authorization into an error that keeps
// the underlying problem details in its chain.
func authorizationError(authz acme.Authorization, domain string) error {
	for _, challenge := range authz.Challenges {
		if challenge.Error != nil {
			return fmt.Errorf("authorization for %s is %s: %w", domain, authz.Status, challenge.Error)
		}
	}

	return fmt.Errorf("authorization for %s is %s", domain, authz.Status)
}

// waitForOrder polls the order until it is valid or invalid.
func (c *Client) waitForOrder(ctx context.Context, order acme.ExtendedOrder, orderURL string) (acme.ExtendedOrder, error) {
	interval := defaultOrderPollInterval
	deadline := c.now().Add(defaultOrderPollTimeout)

	current := order

	attempt := 0
	for {
		attempt++

		switch current.Status {
		case acme.StatusValid:
			acmeLogger().Info("ACME 订单签发成功",
				"layer", "client",
				"order_url", orderURL,
				"cert_url", current.Certificate,
			)

			return current, nil
		case acme.StatusInvalid:
			if err := current.Err(); err != nil {
				acmeLogger().Error("ACME 订单状态无效",
					"layer", "client",
					"order_url", orderURL,
					"status", current.Status,
					"error", outbound.SafeError(err),
				)

				return current, fmt.Errorf("ACME order failed: %w", err)
			}

			orderErr := errors.New("ACME order failed with an invalid status")

			acmeLogger().Error("ACME 订单状态无效",
				"layer", "client",
				"order_url", orderURL,
				"status", current.Status,
				"error", outbound.SafeError(orderErr),
			)

			return current, orderErr
		}

		remaining := deadline.Sub(c.now())
		if remaining <= 0 {
			timeoutErr := errors.New("timeout waiting for the ACME order to be issued")

			acmeLogger().Warn("等待 ACME 订单超时",
				"layer", "client",
				"order_url", orderURL,
				"status", current.Status,
				"error", outbound.SafeError(timeoutErr),
			)

			return current, timeoutErr
		}

		wait := interval
		if wait > remaining {
			wait = remaining
		}

		acmeLogger().Debug("轮询 ACME 订单状态",
			"layer", "client",
			"attempt", attempt,
			"status", current.Status,
			"wait", wait,
		)

		if err := c.sleep(ctx, wait); err != nil {
			return current, fmt.Errorf("wait for ACME order: %w", err)
		}

		next, err := c.core.Orders.Get(orderURL)
		if err != nil {
			return current, fmt.Errorf("poll ACME order: %w", err)
		}

		current = next
		if current.Location == "" {
			current.Location = orderURL
		}

		interval *= 2
		if interval > maxOrderPollInterval {
			interval = maxOrderPollInterval
		}
	}
}

// waitForPropagation waits for the expected TXT value to be visible at the
// given record name, following CNAME indirections. It is best effort: callers
// ignore the returned error and submit the challenge anyway.
func (c *Client) waitForPropagation(ctx context.Context, recordName, expected string) error {
	timeout, interval := c.propagationSettings()
	deadline := c.now().Add(timeout)

	name := c.resolveTXTName(ctx, recordName)

	for {
		records, err := c.lookupTXTRecords(ctx, name)
		if err == nil {
			for _, record := range records {
				if record == expected {
					return nil
				}
			}
		}

		remaining := deadline.Sub(c.now())
		if remaining <= 0 {
			acmeLogger().Warn("DNS-01 记录传播等待超时",
				"layer", "client",
				"record_name", name,
				"timeout", timeout,
			)

			return fmt.Errorf("DNS TXT record %s was not visible within %s", name, timeout)
		}

		wait := interval
		if wait > remaining {
			wait = remaining
		}

		if err := c.sleep(ctx, wait); err != nil {
			return err
		}
	}
}

// resolveTXTName follows CNAMEs for the given full record name (bounded) and
// returns the name that actually holds the TXT record.
func (c *Client) resolveTXTName(ctx context.Context, recordName string) string {
	name := strings.TrimSuffix(strings.TrimSpace(recordName), ".")

	for i := 0; i < maxCNAMEChain; i++ {
		cname, err := c.lookupCNAMERecord(ctx, name)
		if err != nil {
			return name
		}

		cname = strings.TrimSuffix(strings.TrimSpace(cname), ".")
		if cname == "" || strings.EqualFold(cname, name) {
			return name
		}

		name = cname
	}

	return name
}

func (c *Client) lookupTXTRecords(ctx context.Context, name string) ([]string, error) {
	queryCtx, cancel := context.WithTimeout(ctx, dnsQueryTimeout)
	defer cancel()

	return c.lookupTXT(queryCtx, name)
}

func (c *Client) lookupCNAMERecord(ctx context.Context, name string) (string, error) {
	queryCtx, cancel := context.WithTimeout(ctx, dnsQueryTimeout)
	defer cancel()

	return c.lookupCNAME(queryCtx, name)
}

// propagationSettings returns the timeout and interval configured by the DNS
// provider, falling back to the package defaults.
func (c *Client) propagationSettings() (time.Duration, time.Duration) {
	timeout, interval := defaultPropagationTimeout, defaultPropagationInterval

	if provider, ok := c.provider.(ProviderTimeout); ok {
		if providerTimeout, providerInterval := provider.Timeout(); providerTimeout > 0 {
			timeout = providerTimeout
			if providerInterval > 0 {
				interval = providerInterval
			}
		}
	}

	return timeout, interval
}

func (c *Client) retryAfter(value string, fallback time.Duration) time.Duration {
	if value == "" {
		return fallback
	}

	delay, err := api.ParseRetryAfter(value)
	if err != nil || delay <= 0 {
		return fallback
	}

	return delay
}

// certificateSAN returns the identifiers to put in the CSR. The order
// identifiers are preferred because the CA may have normalized them.
func certificateSAN(identifiers []acme.Identifier, fallback []string) []string {
	san := make([]string, 0, len(identifiers))

	for _, identifier := range identifiers {
		if identifier.Value != "" {
			san = append(san, identifier.Value)
		}
	}

	if len(san) == 0 {
		san = append(san, fallback...)
	}

	return san
}

func dns01RecordName(domain string) string {
	domain = strings.TrimSpace(domain)
	domain = strings.TrimPrefix(domain, "*.")
	domain = strings.TrimSuffix(domain, ".")

	return "_acme-challenge." + domain
}

// sanitizeDomains normalizes, validates and deduplicates a domain list while
// preserving wildcard prefixes and IP identifiers.
func sanitizeDomains(domains []string) ([]string, error) {
	result := make([]string, 0, len(domains))
	seen := make(map[string]struct{}, len(domains))

	for _, raw := range domains {
		domain := strings.TrimSpace(raw)
		domain = strings.TrimSuffix(domain, ".")
		if domain == "" {
			continue
		}

		wildcard := strings.HasPrefix(domain, "*.")
		if wildcard {
			domain = strings.TrimPrefix(domain, "*.")
		}

		if ip := net.ParseIP(domain); ip != nil {
			domain = ip.String()
		} else {
			// DNS names are case-insensitive. Lowercasing before IDNA also
			// avoids different punycode for upper- and lowercase input.
			ascii, err := idna.ToASCII(strings.ToLower(domain))
			if err != nil {
				return nil, fmt.Errorf("invalid domain %q: %w", raw, err)
			}

			domain = strings.ToLower(ascii)
		}

		if wildcard {
			domain = "*." + domain
		}

		key := strings.ToLower(domain)
		if _, ok := seen[key]; ok {
			continue
		}

		seen[key] = struct{}{}
		result = append(result, domain)
	}

	if len(result) == 0 {
		return nil, errors.New("obtain certificate: no domains were provided")
	}

	return result, nil
}

// certificateChainLength 返回 PEM 数据中包含的证书数量。
func certificateChainLength(certPEM []byte) int {
	count := 0
	rest := certPEM

	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}

		rest = remaining
		if block.Type == "CERTIFICATE" {
			count++
		}
	}

	return count
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}

	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
