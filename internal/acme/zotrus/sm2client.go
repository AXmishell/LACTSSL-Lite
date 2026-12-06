package zotrusacme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/emmansun/gmsm/smx509"

	"lactssl/internal/acme/compat"
	"lactssl/internal/acme/main"
)

const (
	// zotrusSM2UserAgent 与零信官方客户端保持一致的请求标识。
	zotrusSM2UserAgent = "LACTSSL-Lite/1.0"
	// zotrusSM2MaxBody 限制单个 ACME 响应体大小。
	zotrusSM2MaxBody = 1 << 20
	// zotrusSM2MaxCertificates 限制完整链中的证书数量。
	zotrusSM2MaxCertificates = 16
)

// SM2Order 是零信扩展 newOrder/order 响应。
// 除标准字段外，零信把三张证书（ECC、签名 SM2、加密 SM2）的下载地址
// 直接放在订单对象里，不需要客户端再调用 finalize。
type SM2Order struct {
	Status      string `json:"status"`
	Expires     string `json:"expires,omitempty"`
	Identifiers []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"identifiers,omitempty"`
	Authorizations     []string             `json:"authorizations,omitempty"`
	Finalize           string               `json:"finalize,omitempty"`
	Certificate        string               `json:"certificate,omitempty"`
	CertificateSign    string               `json:"certificateSign,omitempty"`
	CertificateEncrypt string               `json:"certificateEncrypt,omitempty"`
	Error              *acme.ProblemDetails `json:"error,omitempty"`
}

// SM2Identifier 是零信 newOrder 使用的扩展 identifier。
type SM2Identifier struct {
	Type          string `json:"type"`
	Value         string `json:"value"`
	ChallengeType string `json:"challengeType"`
}

// OrderCSRs 是零信快速订单可提交的 CSR 集合（DER 字节）。
// 普通证书只填 CSR；SM2 三证书订单同时填写 CSR、CSRSign、CSREncrypt。
type OrderCSRs struct {
	CSR        []byte
	CSRSign    []byte
	CSREncrypt []byte
}

// SM2NewOrderRequest 是零信扩展 newOrder 请求体。
// 普通证书只发送 csr，因此 csrSign/csrEncrypt 使用 omitempty，
// 避免把空字符串字段提交给零信服务端。
type SM2NewOrderRequest struct {
	Identifiers []SM2Identifier `json:"identifiers"`
	CSR         string          `json:"csr"`
	CSRSign     string          `json:"csrSign,omitempty"`
	CSREncrypt  string          `json:"csrEncrypt,omitempty"`
	NotBefore   string          `json:"notBefore,omitempty"`
	NotAfter    string          `json:"notAfter,omitempty"`
}

// SM2Directory 只保留本客户端需要的目录字段。
type SM2Directory struct {
	NewNonce string `json:"newNonce"`
	NewOrder string `json:"newOrder"`
}

// SM2Client 是一个只实现零信 SM2 扩展下单流程的最小 ACME 客户端。
// 账号注册与 EAB 仍由现有 ACME 流程完成，本客户端只使用已有账号私钥和 kid。
type SM2Client struct {
	ctx        context.Context
	directory  SM2Directory
	accountKey *ecdsa.PrivateKey
	accountURI string
	httpClient *http.Client

	mu    sync.Mutex
	nonce string
}

// NewSM2Client 读取目录并构造客户端。accountKey 只支持 P-256 ECDSA，
// 与现有 EC256 账号保持一致；accountURI 作为 JWS 的 kid。
func NewSM2Client(directoryURL string, accountKey crypto.PrivateKey, accountURI string) (*SM2Client, error) {
	return NewSM2ClientWithContext(context.Background(), directoryURL, accountKey, accountURI)
}

// NewSM2ClientWithContext 与 NewSM2Client 相同，但所有 HTTP
// 请求与目录读取都绑定到 ctx，便于任务取消时中止网络等待。
func NewSM2ClientWithContext(ctx context.Context, directoryURL string, accountKey crypto.PrivateKey, accountURI string) (*SM2Client, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	directoryURL = strings.TrimSpace(directoryURL)
	if directoryURL == "" {
		return nil, errors.New("zotrus sm2: CA directory URL is empty")
	}
	key, ok := accountKey.(*ecdsa.PrivateKey)
	if !ok || key == nil {
		return nil, fmt.Errorf("zotrus sm2: account key must be *ecdsa.PrivateKey, got %T", accountKey)
	}
	if key.Curve == nil || key.Curve.Params() == nil || key.Curve.Params().BitSize != 256 {
		return nil, errors.New("zotrus sm2: account key must use a 256-bit ECDSA curve (P-256)")
	}
	kid := strings.TrimSpace(accountURI)
	if kid == "" {
		return nil, errors.New("zotrus sm2: account URL (kid) is empty")
	}

	httpClient, _ := acmecompat.NewHTTPClient(&http.Client{Timeout: 60 * time.Second})
	client := &SM2Client{
		ctx:        ctx,
		accountKey: key,
		accountURI: kid,
		httpClient: httpClient,
	}
	if err := client.loadDirectory(directoryURL); err != nil {
		return nil, err
	}
	return client, nil
}

func (c *SM2Client) loadDirectory(directoryURL string) error {
	ctx := c.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, directoryURL, nil)
	if err != nil {
		return fmt.Errorf("zotrus sm2: build directory request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", zotrusSM2UserAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("zotrus sm2: get directory: %w", err)
	}
	defer resp.Body.Close()

	c.storeNonce(resp.Header)
	body, err := readZotrusSM2Body(resp.Body)
	if err != nil {
		return fmt.Errorf("zotrus sm2: read directory: %w", err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return zotrusSM2ResponseError(req.Method, directoryURL, resp.StatusCode, body)
	}

	var directory SM2Directory
	if err := json.Unmarshal(body, &directory); err != nil {
		return fmt.Errorf("zotrus sm2: decode directory: %w", err)
	}
	directory.NewNonce = ResolveURL(directoryURL, directory.NewNonce)
	directory.NewOrder = ResolveURL(directoryURL, directory.NewOrder)
	if directory.NewNonce == "" {
		return errors.New("zotrus sm2: directory missing newNonce URL")
	}
	if directory.NewOrder == "" {
		return errors.New("zotrus sm2: directory missing newOrder URL")
	}
	c.directory = directory
	return nil
}

// NewOrder 创建零信 SM2 三证书订单。三个 CSR 都是 DER 字节，按官方客户端
// 使用带 padding 的 base64url 编码。保留此方法以兼容既有 SM2 调用。
func (c *SM2Client) NewOrder(domains []string, challengeType string, eccCSR, signCSR, encCSR []byte, notBefore, notAfter time.Time) (*SM2Order, string, error) {
	if len(eccCSR) == 0 || len(signCSR) == 0 || len(encCSR) == 0 {
		return nil, "", errors.New("zotrus sm2: all three CSRs are required")
	}
	return c.NewOrderWithCSRs(domains, challengeType, OrderCSRs{
		CSR:        eccCSR,
		CSRSign:    signCSR,
		CSREncrypt: encCSR,
	}, notBefore, notAfter)
}

// NewOrderWithCSR 创建零信快速订单，并在 newOrder 时直接提交普通证书 CSR。
// 普通证书只发送 csr 字段，不发送 csrSign/csrEncrypt；后续通过轮询订单
// 直到 valid 后下载 certificate，无需再调用 finalize。
func (c *SM2Client) NewOrderWithCSR(domains []string, challengeType string, csr []byte, notBefore, notAfter time.Time) (*SM2Order, string, error) {
	if len(csr) == 0 {
		return nil, "", errors.New("zotrus sm2: csr is required")
	}
	return c.NewOrderWithCSRs(domains, challengeType, OrderCSRs{CSR: csr}, notBefore, notAfter)
}

// NewOrderWithCSRs 是零信快速下单的通用实现。CSRSign 与 CSREncrypt
// 必须同时提供（SM2 三证书）或同时省略（普通证书）。
func (c *SM2Client) NewOrderWithCSRs(domains []string, challengeType string, csrs OrderCSRs, notBefore, notAfter time.Time) (*SM2Order, string, error) {
	if len(csrs.CSR) == 0 {
		return nil, "", errors.New("zotrus sm2: csr is required")
	}
	hasSign := len(csrs.CSRSign) > 0
	hasEncrypt := len(csrs.CSREncrypt) > 0
	if hasSign != hasEncrypt {
		return nil, "", errors.New("zotrus sm2: csrSign and csrEncrypt must be provided together")
	}

	identifiers := make([]SM2Identifier, 0, len(domains))
	for _, domain := range domains {
		domain = strings.TrimSpace(domain)
		if domain == "" {
			continue
		}
		identifiers = append(identifiers, SM2Identifier{
			Type:          "dns",
			Value:         domain,
			ChallengeType: strings.TrimSpace(challengeType),
		})
	}
	if len(identifiers) == 0 {
		return nil, "", errors.New("zotrus sm2: at least one domain is required")
	}

	orderRequest := SM2NewOrderRequest{
		Identifiers: identifiers,
		CSR:         base64.URLEncoding.EncodeToString(csrs.CSR),
	}
	if hasSign {
		orderRequest.CSRSign = base64.URLEncoding.EncodeToString(csrs.CSRSign)
		orderRequest.CSREncrypt = base64.URLEncoding.EncodeToString(csrs.CSREncrypt)
	}
	if !notBefore.IsZero() {
		orderRequest.NotBefore = notBefore.Format(time.RFC3339)
	}
	if !notAfter.IsZero() {
		orderRequest.NotAfter = notAfter.Format(time.RFC3339)
	}

	payload, err := json.Marshal(orderRequest)
	if err != nil {
		return nil, "", fmt.Errorf("zotrus sm2: encode new order: %w", err)
	}
	body, header, err := c.postJWS(c.directory.NewOrder, payload)
	if err != nil {
		return nil, "", err
	}

	orderURL := ""
	if header != nil {
		orderURL = ResolveURL(c.directory.NewOrder, header.Get("Location"))
	}
	if orderURL == "" {
		return nil, "", errors.New("zotrus sm2: new order response missing Location header")
	}

	var order SM2Order
	if err := json.Unmarshal(body, &order); err != nil {
		return nil, "", fmt.Errorf("zotrus sm2: decode new order response: %w", err)
	}
	return &order, orderURL, nil
}

// FetchOrder 使用 POST-as-GET 读取订单。
func (c *SM2Client) FetchOrder(orderURL string) (*SM2Order, error) {
	orderURL = strings.TrimSpace(orderURL)
	if orderURL == "" {
		return nil, errors.New("zotrus sm2: order URL is empty")
	}
	body, _, err := c.PostAsGet(orderURL)
	if err != nil {
		return nil, err
	}
	var order SM2Order
	if err := json.Unmarshal(body, &order); err != nil {
		return nil, fmt.Errorf("zotrus sm2: decode order response: %w", err)
	}
	return &order, nil
}

// DownloadCertificate 使用 POST-as-GET 下载证书。响应可以是完整链，也可以
// 只有 leaf 并通过 Link: <issuer>;rel="up" 指向签发者。
func (c *SM2Client) DownloadCertificate(certURL string) (*smx509.Certificate, string, error) {
	certURL = strings.TrimSpace(certURL)
	if certURL == "" {
		return nil, "", errors.New("zotrus sm2: certificate URL is empty")
	}

	body, header, err := c.PostAsGet(certURL)
	if err != nil {
		return nil, "", err
	}
	certificates, err := parseZotrusSM2CertificatePEM(body)
	if err != nil {
		return nil, "", fmt.Errorf("zotrus sm2: parse certificate response: %w", err)
	}
	if len(certificates) == 0 {
		return nil, "", errors.New("zotrus sm2: certificate response contains no certificate")
	}

	if len(certificates) == 1 {
		if upLink := zotrusSM2UpLink(header); upLink != "" {
			issuerURL := ResolveURL(certURL, upLink)
			issuerBody, _, err := c.PostAsGet(issuerURL)
			if err != nil {
				return nil, "", fmt.Errorf("zotrus sm2: download issuer certificate: %w", err)
			}
			issuers, err := parseZotrusSM2CertificatePEM(issuerBody)
			if err != nil {
				return nil, "", fmt.Errorf("zotrus sm2: parse issuer certificate: %w", err)
			}
			certificates = append(certificates, issuers...)
		}
	}

	fullchain, err := normalizeZotrusSM2Chain(certificates)
	if err != nil {
		return nil, "", err
	}
	return certificates[0], fullchain, nil
}

// PostAsGet 发送空 payload 的 POST-as-GET 请求。
func (c *SM2Client) PostAsGet(url string) ([]byte, http.Header, error) {
	return c.postJWS(url, nil)
}

// postJWS 对请求签名并发送；badNonce 时最多重试一次。
func (c *SM2Client) postJWS(url string, payload []byte) ([]byte, http.Header, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		nonce, err := c.takeNonce()
		if err != nil {
			return nil, nil, err
		}
		body, header, status, err := c.doJWS(url, payload, nonce)
		if err != nil {
			return nil, nil, err
		}
		if status >= http.StatusOK && status < http.StatusMultipleChoices {
			return body, header, nil
		}

		lastErr = zotrusSM2ResponseError(http.MethodPost, url, status, body)
		var problem *acme.ProblemDetails
		if attempt == 0 && errors.As(lastErr, &problem) && problem.Type == "urn:ietf:params:acme:error:badNonce" {
			continue
		}
		return nil, header, lastErr
	}
	return nil, nil, lastErr
}

func (c *SM2Client) doJWS(url string, payload []byte, nonce string) ([]byte, http.Header, int, error) {
	protectedJSON, err := json.Marshal(struct {
		Alg   string `json:"alg"`
		Nonce string `json:"nonce"`
		URL   string `json:"url"`
		KID   string `json:"kid"`
	}{
		Alg:   "ES256",
		Nonce: nonce,
		URL:   url,
		KID:   c.accountURI,
	})
	if err != nil {
		return nil, nil, 0, fmt.Errorf("zotrus sm2: encode protected header: %w", err)
	}

	protected := base64.RawURLEncoding.EncodeToString(protectedJSON)
	encodedPayload := ""
	if len(payload) > 0 {
		encodedPayload = base64.RawURLEncoding.EncodeToString(payload)
	}
	signingInput := protected + "." + encodedPayload
	digest := sha256.Sum256([]byte(signingInput))

	r, s, err := ecdsa.Sign(rand.Reader, c.accountKey, digest[:])
	if err != nil {
		return nil, nil, 0, fmt.Errorf("zotrus sm2: sign request: %w", err)
	}
	size := (c.accountKey.Curve.Params().BitSize + 7) / 8
	signature := make([]byte, size*2)
	r.FillBytes(signature[:size])
	s.FillBytes(signature[size:])

	requestBody, err := json.Marshal(struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}{
		Protected: protected,
		Payload:   encodedPayload,
		Signature: base64.RawURLEncoding.EncodeToString(signature),
	})
	if err != nil {
		return nil, nil, 0, fmt.Errorf("zotrus sm2: encode JWS: %w", err)
	}

	ctx := c.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(requestBody))
	if err != nil {
		return nil, nil, 0, fmt.Errorf("zotrus sm2: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/jose+json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", zotrusSM2UserAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("zotrus sm2: post request: %w", err)
	}
	defer resp.Body.Close()

	c.storeNonce(resp.Header)
	body, err := readZotrusSM2Body(resp.Body)
	if err != nil {
		return nil, nil, resp.StatusCode, fmt.Errorf("zotrus sm2: read response: %w", err)
	}
	return body, resp.Header, resp.StatusCode, nil
}

func (c *SM2Client) takeNonce() (string, error) {
	c.mu.Lock()
	nonce := c.nonce
	c.nonce = ""
	c.mu.Unlock()
	if nonce != "" {
		return nonce, nil
	}
	return c.fetchNonce()
}

func (c *SM2Client) storeNonce(header http.Header) {
	if header == nil {
		return
	}
	nonce := strings.TrimSpace(header.Get("Replay-Nonce"))
	if nonce == "" {
		return
	}
	c.mu.Lock()
	c.nonce = nonce
	c.mu.Unlock()
}

func (c *SM2Client) fetchNonce() (string, error) {
	ctx := c.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, c.directory.NewNonce, nil)
	if err != nil {
		return "", fmt.Errorf("zotrus sm2: build new nonce request: %w", err)
	}
	req.Header.Set("User-Agent", zotrusSM2UserAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("zotrus sm2: get new nonce: %w", err)
	}
	defer resp.Body.Close()

	nonce := strings.TrimSpace(resp.Header.Get("Replay-Nonce"))
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("zotrus sm2: new nonce returned HTTP %d", resp.StatusCode)
	}
	if nonce == "" {
		return "", errors.New("zotrus sm2: new nonce response missing Replay-Nonce")
	}
	return nonce, nil
}

func readZotrusSM2Body(reader io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(reader, zotrusSM2MaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > zotrusSM2MaxBody {
		return nil, fmt.Errorf("response body exceeds %d bytes", zotrusSM2MaxBody)
	}
	return body, nil
}

func zotrusSM2ResponseError(method, url string, status int, body []byte) error {
	var problem acme.ProblemDetails
	if err := json.Unmarshal(body, &problem); err == nil && (problem.Type != "" || problem.Detail != "") {
		if problem.HTTPStatus == 0 {
			problem.HTTPStatus = status
		}
		if problem.Method == "" {
			problem.Method = method
		}
		if problem.URL == "" {
			problem.URL = url
		}
		return &problem
	}

	detail := strings.TrimSpace(string(body))
	if len(detail) > 200 {
		detail = detail[:200]
	}
	if detail == "" {
		return fmt.Errorf("zotrus sm2: %s %s returned HTTP %d", method, url, status)
	}
	return fmt.Errorf("zotrus sm2: %s %s returned HTTP %d: %s", method, url, status, detail)
}

var errZotrusSM2InvalidCertificatePEM = errors.New("certificate response contains non-certificate data")

func parseZotrusSM2CertificatePEM(data []byte) ([]*smx509.Certificate, error) {
	rest := data
	var certificates []*smx509.Certificate
	for {
		rest = bytes.TrimLeft(rest, " \t\r\n")
		if len(rest) == 0 {
			break
		}
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errZotrusSM2InvalidCertificatePEM
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errZotrusSM2InvalidCertificatePEM
		}
		certificate, err := smx509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("invalid certificate: %w", err)
		}
		certificates = append(certificates, certificate)
		rest = next
	}
	return certificates, nil
}

func normalizeZotrusSM2Chain(certificates []*smx509.Certificate) (string, error) {
	var out bytes.Buffer
	seen := make(map[string]bool, len(certificates))
	count := 0
	for _, certificate := range certificates {
		if certificate == nil {
			continue
		}
		key := string(certificate.Raw)
		if seen[key] {
			continue
		}
		seen[key] = true
		count++
		if count > zotrusSM2MaxCertificates {
			return "", fmt.Errorf("certificate chain exceeds %d certificates", zotrusSM2MaxCertificates)
		}
		out.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw}))
	}
	if count == 0 {
		return "", errors.New("certificate chain is empty")
	}
	return out.String(), nil
}

func zotrusSM2UpLink(header http.Header) string {
	if header == nil {
		return ""
	}
	for _, value := range header.Values("Link") {
		for _, part := range strings.Split(value, ",") {
			lower := strings.ToLower(part)
			if !strings.Contains(lower, `rel="up"`) && !strings.Contains(lower, "rel=up") {
				continue
			}
			start := strings.Index(part, "<")
			end := strings.Index(part, ">")
			if start >= 0 && end > start {
				return strings.TrimSpace(part[start+1 : end])
			}
		}
	}
	return ""
}
