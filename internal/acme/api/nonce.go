package api

import (
	"errors"
	"fmt"
	"net/http"
	"sync"
)

// nonceManager caches Replay-Nonce values and fetches new ones from the
// directory's newNonce endpoint.
type nonceManager struct {
	mu       sync.Mutex
	nonces   []string
	nonceURL string
	doer     *doer
}

func newNonceManager(do *doer, nonceURL string) *nonceManager {
	return &nonceManager{
		doer:     do,
		nonceURL: nonceURL,
	}
}

// pop removes and returns the most recently seen nonce.
func (n *nonceManager) pop() (string, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()

	if len(n.nonces) == 0 {
		return "", false
	}

	nonce := n.nonces[len(n.nonces)-1]
	n.nonces = n.nonces[:len(n.nonces)-1]

	return nonce, true
}

// push stores a nonce for later use.
func (n *nonceManager) push(nonce string) {
	if nonce == "" {
		return
	}

	n.mu.Lock()
	defer n.mu.Unlock()

	n.nonces = append(n.nonces, nonce)
}

// nonce returns a cached nonce, or fetches a fresh one with a HEAD request.
func (n *nonceManager) nonce() (string, error) {
	if nonce, ok := n.pop(); ok {
		return nonce, nil
	}

	if n.nonceURL == "" {
		return "", errors.New("directory is missing the newNonce URL")
	}

	resp, err := n.doer.head(n.nonceURL)
	if err != nil {
		return "", fmt.Errorf("failed to get nonce from HTTP HEAD: %w", err)
	}

	return nonceFromResponse(resp)
}

// nonceFromResponse extracts a nonce from an HTTP response.
func nonceFromResponse(resp *http.Response) (string, error) {
	if resp == nil {
		return "", errNilResponse
	}

	nonce := resp.Header.Get("Replay-Nonce")
	if nonce == "" {
		return "", errors.New("server did not respond with a proper nonce header")
	}

	return nonce, nil
}
