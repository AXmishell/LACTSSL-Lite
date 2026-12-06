package api

import (
	"lactssl/internal/acme/main"
)

// AuthorizationService is the ACME authorization service.
type AuthorizationService service

// Get gets an authorization.
func (c *AuthorizationService) Get(authzURL string) (acme.Authorization, error) {
	if authzURL == "" {
		return acme.Authorization{}, errEmptyURL("authorization", "get")
	}

	var authz acme.Authorization

	if _, err := c.core.postAsGet(authzURL, &authz); err != nil {
		return acme.Authorization{}, err
	}

	return authz, nil
}

// Deactivate deactivates an authorization.
func (c *AuthorizationService) Deactivate(authzURL string) error {
	if authzURL == "" {
		return errEmptyURL("authorization", "deactivate")
	}

	var disabledAuth acme.Authorization

	_, err := c.core.post(authzURL, acme.Authorization{Status: acme.StatusDeactivated}, &disabledAuth)

	return err
}
