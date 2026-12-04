package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// maxBodySize is the maximum size of a JSON or certificate response body that
// will be read (1 MiB).
const maxBodySize = 1024 * 1024

type service struct {
	core *Core
}

// getLink returns the first link with the given relation.
func getLink(header http.Header, rel string) string {
	links := getLinks(header, rel)
	if len(links) < 1 {
		return ""
	}

	return links[0]
}

// getLinks returns all links with the given relation from the Link headers.
func getLinks(header http.Header, rel string) []string {
	var links []string

	for _, value := range header.Values("Link") {
		for _, part := range splitLinkHeader(value) {
			target, params := parseLinkValue(part)
			if target == "" {
				continue
			}

			if params["rel"] == rel {
				links = append(links, target)
			}
		}
	}

	return links
}

// splitLinkHeader splits a Link header value on commas that are not inside
// angle brackets or quoted strings.
func splitLinkHeader(value string) []string {
	var (
		parts   []string
		current strings.Builder
		inAngle bool
		inQuote bool
	)

	for i := 0; i < len(value); i++ {
		c := value[i]

		switch {
		case c == '"' && !inAngle:
			inQuote = !inQuote
			current.WriteByte(c)
		case c == '<' && !inQuote:
			inAngle = true
			current.WriteByte(c)
		case c == '>' && !inQuote:
			inAngle = false
			current.WriteByte(c)
		case c == ',' && !inAngle && !inQuote:
			parts = append(parts, strings.TrimSpace(current.String()))
			current.Reset()
		default:
			current.WriteByte(c)
		}
	}

	if trimmed := strings.TrimSpace(current.String()); trimmed != "" {
		parts = append(parts, trimmed)
	}

	return parts
}

// parseLinkValue parses a single link value such as `<https://example.com>; rel="up"`.
func parseLinkValue(value string) (string, map[string]string) {
	start := strings.IndexByte(value, '<')
	if start < 0 {
		return "", nil
	}

	end := strings.IndexByte(value[start+1:], '>')
	if end < 0 {
		return "", nil
	}

	target := value[start+1 : start+1+end]
	params := make(map[string]string)

	for _, param := range strings.Split(value[start+1+end+1:], ";") {
		param = strings.TrimSpace(param)
		if param == "" {
			continue
		}

		key, val, found := strings.Cut(param, "=")
		if !found {
			continue
		}

		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		val = strings.Trim(val, `"`)
		params[key] = val
	}

	return target, params
}

// getLocation returns the value of the Location header.
func getLocation(resp *http.Response) string {
	if resp == nil {
		return ""
	}

	return resp.Header.Get("Location")
}

// locationFromResponse returns the Location header resolved against the
// request URL.
func locationFromResponse(resp *http.Response) string {
	if resp == nil {
		return ""
	}

	base := ""
	if resp.Request != nil && resp.Request.URL != nil {
		base = resp.Request.URL.String()
	}

	return resolveReference(base, getLocation(resp))
}

// getRetryAfter returns the value of the Retry-After header.
func getRetryAfter(resp *http.Response) string {
	if resp == nil {
		return ""
	}

	return resp.Header.Get("Retry-After")
}

// resolveReference resolves ref against base. Absolute references are returned
// unchanged, and unparsable references are returned as-is.
func resolveReference(base, ref string) string {
	if ref == "" {
		return ""
	}

	refURL, err := url.Parse(ref)
	if err != nil {
		return ref
	}

	if refURL.IsAbs() {
		return ref
	}

	baseURL, err := url.Parse(base)
	if err != nil || !baseURL.IsAbs() {
		return ref
	}

	return baseURL.ResolveReference(refURL).String()
}

// readLimited reads at most maxBodySize bytes and returns an error if the body
// is larger.
func readLimited(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBodySize+1))
	if err != nil {
		return nil, err
	}

	if len(data) > maxBodySize {
		return nil, fmt.Errorf("response body exceeds the maximum size of %d bytes", maxBodySize)
	}

	return data, nil
}

// ParseRetryAfter parses the Retry-After header value according to RFC 7231.
// The header can be either delay-seconds (numeric) or an HTTP-date.
// https://datatracker.ietf.org/doc/html/rfc7231#section-7.1.3
func ParseRetryAfter(value string) (time.Duration, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, nil
	}

	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		if seconds < 0 {
			return 0, nil
		}

		return time.Duration(seconds) * time.Second, nil
	}

	retryTime, err := http.ParseTime(value)
	if err != nil {
		return 0, fmt.Errorf("invalid Retry-After value: %q", value)
	}

	duration := time.Until(retryTime)
	if duration < 0 {
		return 0, nil
	}

	return duration, nil
}

// errEmptyURL is returned by service methods that require a non-empty URL.
func errEmptyURL(serviceName, action string) error {
	return errors.New(serviceName + "[" + action + "]: empty URL")
}
