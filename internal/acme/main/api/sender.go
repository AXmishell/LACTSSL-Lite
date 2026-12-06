package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"time"

	"lactssl/internal/acme/main"
)

// defaultRequestTimeout is applied to a shallow copy of the caller's HTTP
// client when it does not define its own timeout.
const defaultRequestTimeout = 60 * time.Second

// requestOption mutates request headers before the request is sent.
type requestOption func(http.Header)

func withHeader(key, value string) requestOption {
	return func(header http.Header) {
		header.Set(key, value)
	}
}

// doer performs HTTP requests with a proper User-Agent.
type doer struct {
	ctx       context.Context
	client    *http.Client
	userAgent string
}

// newDoer creates a new doer bound to ctx. The provided client is never
// mutated: when it has no timeout, a shallow copy with a sane default timeout
// is used. A nil ctx is treated as context.Background().
func newDoer(ctx context.Context, client *http.Client, userAgent string) *doer {
	if ctx == nil {
		ctx = context.Background()
	}
	if client == nil {
		client = &http.Client{}
	}

	effective := *client
	if effective.Timeout == 0 {
		effective.Timeout = defaultRequestTimeout
	}

	return &doer{
		ctx:       ctx,
		client:    &effective,
		userAgent: userAgent,
	}
}

// get performs an HTTP GET request and decodes a JSON response when response is
// not nil.
func (d *doer) get(url string, response any) (*http.Response, error) {
	req, err := d.newRequest(http.MethodGet, url, nil, nil)
	if err != nil {
		return nil, err
	}

	return d.do(req, response)
}

// head performs an HTTP HEAD request. The response body is closed before this
// function returns.
func (d *doer) head(url string) (*http.Response, error) {
	req, err := d.newRequest(http.MethodHead, url, nil, nil)
	if err != nil {
		return nil, err
	}

	resp, err := d.do(req, nil)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}

	return resp, err
}

// post performs an HTTP POST request and decodes a JSON response when response
// is not nil. When response is nil the caller is responsible for closing the
// response body.
func (d *doer) post(url string, body io.Reader, contentType string, response any, opts ...requestOption) (*http.Response, error) {
	req, err := d.newRequest(http.MethodPost, url, body, opts)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", contentType)

	return d.do(req, response)
}

func (d *doer) newRequest(method, uri string, body io.Reader, opts []requestOption) (*http.Request, error) {
	ctx := d.ctx
	if ctx == nil {
		ctx = context.Background()
	}

	req, err := http.NewRequestWithContext(ctx, method, uri, body)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("User-Agent", d.formatUserAgent())

	for _, opt := range opts {
		if opt != nil {
			opt(req.Header)
		}
	}

	return req, nil
}

func (d *doer) formatUserAgent() string {
	ua := strings.TrimSpace(d.userAgent)
	if ua == "" {
		ua = "lactssl-acme"
	}

	return fmt.Sprintf("%s (%s; %s)", ua, runtime.GOOS, runtime.GOARCH)
}

func (d *doer) do(req *http.Request, response any) (*http.Response, error) {
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode >= http.StatusBadRequest {
		body, readErr := readLimited(resp.Body)
		_ = resp.Body.Close()

		if readErr != nil {
			return resp, &acme.ProblemDetails{
				HTTPStatus: resp.StatusCode,
				Detail:     fmt.Sprintf("failed to read error response: %v", readErr),
				Method:     req.Method,
				URL:        req.URL.String(),
			}
		}

		return resp, newProblemError(req, resp, body)
	}

	if response == nil {
		return resp, nil
	}

	defer resp.Body.Close()

	raw, err := readLimited(resp.Body)
	if err != nil {
		return resp, fmt.Errorf("failed to read response body: %w", err)
	}

	if err := json.Unmarshal(raw, response); err != nil {
		return resp, fmt.Errorf("failed to unmarshal %q to type %T: %w", truncate(raw), response, err)
	}

	return resp, nil
}

// newProblemError builds an error from a non-2xx response, mapping the ACME
// error types handled specially by the client.
func newProblemError(req *http.Request, resp *http.Response, body []byte) error {
	problem := &acme.ProblemDetails{}

	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, problem); err != nil {
			problem = &acme.ProblemDetails{}
		}
	}

	problem.Method = req.Method
	problem.URL = req.URL.String()

	if problem.HTTPStatus == 0 {
		problem.HTTPStatus = resp.StatusCode
	}

	if problem.Detail == "" && problem.Type == "" {
		problem.Detail = strings.TrimSpace(string(body))
	}

	switch {
	case resp.StatusCode == http.StatusBadRequest && problem.Type == acme.BadNonceErr:
		return &acme.NonceError{ProblemDetails: problem}
	case resp.StatusCode == http.StatusConflict && problem.Type == acme.AlreadyReplacedErr:
		return &acme.AlreadyReplacedError{ProblemDetails: problem}
	case resp.StatusCode == http.StatusTooManyRequests && problem.Type == acme.RateLimitedErr:
		return &acme.RateLimitedError{
			ProblemDetails: problem,
			RetryAfter:     resp.Header.Get("Retry-After"),
		}
	default:
		return problem
	}
}

func truncate(data []byte) string {
	const max = 256
	if len(data) > max {
		return string(data[:max]) + "..."
	}

	return string(data)
}

// sleepWithContext waits for d or until ctx is canceled, whichever comes first.
func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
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

// errNilResponse is returned when a nonce response is missing.
var errNilResponse = errors.New("nil response")
