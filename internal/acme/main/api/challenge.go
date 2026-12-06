package api

import (
	"net/http"

	"lactssl/internal/acme/main"
)

// ChallengeService is the ACME challenge service.
type ChallengeService service

// New initiates a challenge.
func (c *ChallengeService) New(chlgURL string) (acme.ExtendedChallenge, error) {
	if chlgURL == "" {
		return acme.ExtendedChallenge{}, errEmptyURL("challenge", "new")
	}

	// Challenge initiation is done by sending a JWS payload containing the
	// trivial JSON object `{}`.
	var chlng acme.ExtendedChallenge

	resp, err := c.core.post(chlgURL, struct{}{}, &chlng)
	if err != nil {
		return acme.ExtendedChallenge{}, err
	}

	c.fillHeaders(resp, &chlng)

	return chlng, nil
}

// Get gets a challenge.
func (c *ChallengeService) Get(chlgURL string) (acme.ExtendedChallenge, error) {
	if chlgURL == "" {
		return acme.ExtendedChallenge{}, errEmptyURL("challenge", "get")
	}

	var chlng acme.ExtendedChallenge

	resp, err := c.core.postAsGet(chlgURL, &chlng)
	if err != nil {
		return acme.ExtendedChallenge{}, err
	}

	c.fillHeaders(resp, &chlng)

	return chlng, nil
}

func (c *ChallengeService) fillHeaders(resp *http.Response, chlng *acme.ExtendedChallenge) {
	if resp == nil {
		return
	}

	base := ""
	if resp.Request != nil && resp.Request.URL != nil {
		base = resp.Request.URL.String()
	}

	chlng.AuthorizationURL = resolveReference(base, getLink(resp.Header, "up"))
	chlng.RetryAfter = getRetryAfter(resp)
}
