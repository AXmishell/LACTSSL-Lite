package api

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"lactssl/internal/acme/main"
)

// retry defaults for bad nonce handling.
const (
	defaultRetryInitial = 200 * time.Millisecond
	defaultRetryMax     = 5 * time.Second
	defaultRetryBudget  = 20 * time.Second
)

// Core is the ACME v2 low level client.
type Core struct {
	doer      *doer
	nonces    *nonceManager
	jws       *jwsSigner
	directory acme.Directory
	dirURL    string

	retryInitial time.Duration
	retryMax     time.Duration
	retryBudget  time.Duration

	HTTPClient *http.Client

	common         service // Reuse a single struct instead of allocating one for each service on the heap.
	Accounts       *AccountService
	Authorizations *AuthorizationService
	Certificates   *CertificateService
	Challenges     *ChallengeService
	Orders         *OrderService
}

// New creates a new Core bound to context.Background().
func New(httpClient *http.Client, userAgent, caDirURL, kid string, privateKey crypto.PrivateKey) (*Core, error) {
	return NewWithContext(context.Background(), httpClient, userAgent, caDirURL, kid, privateKey)
}

// NewWithContext creates a new Core whose HTTP requests and directory fetch are
// bound to ctx. A nil ctx is treated as context.Background().
func NewWithContext(ctx context.Context, httpClient *http.Client, userAgent, caDirURL, kid string, privateKey crypto.PrivateKey) (*Core, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if privateKey == nil {
		return nil, errors.New("acme/api: private key is required")
	}

	do := newDoer(ctx, httpClient, userAgent)

	dir, err := getDirectory(do, caDirURL)
	if err != nil {
		return nil, err
	}

	dir = resolveDirectory(dir, caDirURL)

	nonceManager := newNonceManager(do, dir.NewNonceURL)
	jws := &jwsSigner{privateKey: privateKey, kid: kid, nonces: nonceManager}

	c := &Core{
		doer:         do,
		nonces:       nonceManager,
		jws:          jws,
		directory:    dir,
		dirURL:       caDirURL,
		retryInitial: defaultRetryInitial,
		retryMax:     defaultRetryMax,
		retryBudget:  defaultRetryBudget,
		HTTPClient:   do.client,
	}

	c.common.core = c
	c.Accounts = (*AccountService)(&c.common)
	c.Authorizations = (*AuthorizationService)(&c.common)
	c.Certificates = (*CertificateService)(&c.common)
	c.Challenges = (*ChallengeService)(&c.common)
	c.Orders = (*OrderService)(&c.common)

	return c, nil
}

// GetDirectory returns the ACME directory.
func (a *Core) GetDirectory() acme.Directory {
	return a.directory
}

// GetKeyAuthorization returns the key authorization for a challenge token:
// token + "." + base64url(SHA-256(JWK thumbprint)).
func (a *Core) GetKeyAuthorization(token string) (string, error) {
	return a.jws.keyAuthorization(token)
}

// SetKID sets the account key identifier (the account URL).
func (a *Core) SetKID(kid string) {
	a.jws.setKID(kid)
}

// post performs an HTTP POST request and parses the response body as JSON.
func (a *Core) post(uri string, reqBody, response any) (*http.Response, error) {
	content, err := json.Marshal(reqBody)
	if err != nil {
		return nil, errors.New("failed to marshal message")
	}

	return a.retrievablePost(uri, content, response)
}

// postAsGet performs an HTTP POST ("POST-as-GET") request.
// https://www.rfc-editor.org/rfc/rfc8555.html#section-6.3
func (a *Core) postAsGet(uri string, response any) (*http.Response, error) {
	return a.retrievablePost(uri, []byte{}, response)
}

// retrievablePost signs and sends a POST request, retrying with a fresh nonce
// when the server reports a bad nonce.
func (a *Core) retrievablePost(uri string, content []byte, response any, opts ...requestOption) (*http.Response, error) {
	uri = a.resolveURL(uri)

	budget := a.retryBudget
	if budget <= 0 {
		budget = defaultRetryBudget
	}

	interval := a.retryInitial
	if interval <= 0 {
		interval = defaultRetryInitial
	}

	maxInterval := a.retryMax
	if maxInterval <= 0 {
		maxInterval = defaultRetryMax
	}

	deadline := time.Now().Add(budget)

	for {
		resp, err := a.signedPost(uri, content, response, opts...)
		if err == nil {
			return resp, nil
		}

		var nonceErr *acme.NonceError
		if !errors.As(err, &nonceErr) {
			return resp, err
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return resp, err
		}

		wait := interval
		if wait > remaining {
			wait = remaining
		}

		if err := sleepWithContext(a.doer.ctx, wait); err != nil {
			return resp, err
		}

		interval *= 2
		if interval > maxInterval {
			interval = maxInterval
		}
	}
}

func (a *Core) signedPost(uri string, content []byte, response any, opts ...requestOption) (*http.Response, error) {
	signedContent, err := a.jws.sign(uri, content)
	if err != nil {
		return nil, fmt.Errorf("failed to post JWS message: failed to sign content: %w", err)
	}

	signedBody := bytes.NewReader(signedContent)

	resp, err := a.doer.post(uri, signedBody, "application/jose+json", response, opts...)

	// Remember the nonce even when the request failed: the server may send a
	// fresh Replay-Nonce together with the error.
	if resp != nil {
		if nonce := resp.Header.Get("Replay-Nonce"); nonce != "" {
			a.nonces.push(nonce)
		}
	}

	return resp, err
}

// signEABContent signs an external account binding payload.
func (a *Core) signEABContent(newAccountURL, kid string, hmacKey []byte) ([]byte, error) {
	jwkJSON, err := publicJWKJSON(a.jws.privateKey)
	if err != nil {
		return nil, fmt.Errorf("acme: error encoding eab jwk key: %w", err)
	}

	return a.jws.signEAB(newAccountURL, kid, hmacKey, jwkJSON)
}

// resolveURL resolves relative references against the directory URL.
func (a *Core) resolveURL(ref string) string {
	if ref == "" {
		return ""
	}

	return resolveReference(a.dirURL, ref)
}

// getDirectory retrieves and validates the ACME directory.
func getDirectory(do *doer, caDirURL string) (acme.Directory, error) {
	var dir acme.Directory

	if _, err := do.get(caDirURL, &dir); err != nil {
		return dir, fmt.Errorf("get directory at %q: %w", caDirURL, err)
	}

	if dir.NewAccountURL == "" {
		return dir, errors.New("directory missing new registration URL (newAccount)")
	}

	if dir.NewOrderURL == "" {
		return dir, errors.New("directory missing new order URL (newOrder)")
	}

	return dir, nil
}

// resolveDirectory resolves relative endpoint URLs against the directory URL.
func resolveDirectory(dir acme.Directory, base string) acme.Directory {
	dir.NewNonceURL = resolveReference(base, dir.NewNonceURL)
	dir.NewAccountURL = resolveReference(base, dir.NewAccountURL)
	dir.NewOrderURL = resolveReference(base, dir.NewOrderURL)
	dir.NewAuthzURL = resolveReference(base, dir.NewAuthzURL)
	dir.RevokeCertURL = resolveReference(base, dir.RevokeCertURL)
	dir.KeyChangeURL = resolveReference(base, dir.KeyChangeURL)
	dir.RenewalInfo = resolveReference(base, dir.RenewalInfo)

	return dir
}
