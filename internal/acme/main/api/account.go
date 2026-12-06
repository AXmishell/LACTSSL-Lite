package api

import (
	"encoding/base64"
	"errors"
	"fmt"

	"lactssl/internal/acme/main"
)

// AccountService is the ACME account service.
type AccountService service

// New creates a new account.
func (a *AccountService) New(req acme.Account) (acme.ExtendedAccount, error) {
	var account acme.Account

	resp, err := a.core.post(a.core.GetDirectory().NewAccountURL, req, &account)
	location := getLocation(resp)

	// Preserve the account URL exactly as sent by the server, even when the
	// server returned an error (for example HTTP 409 when the account already
	// exists).
	if location != "" {
		a.core.SetKID(location)
	}

	if err != nil {
		return acme.ExtendedAccount{Location: location}, err
	}

	return acme.ExtendedAccount{Account: account, Location: location}, nil
}

// NewEAB creates a new account with an External Account Binding.
func (a *AccountService) NewEAB(accMsg acme.Account, kid, hmacEncoded string) (acme.ExtendedAccount, error) {
	hmacKey, err := decodeEABHmac(hmacEncoded)
	if err != nil {
		return acme.ExtendedAccount{}, err
	}

	eabJWS, err := a.core.signEABContent(a.core.GetDirectory().NewAccountURL, kid, hmacKey)
	if err != nil {
		return acme.ExtendedAccount{}, fmt.Errorf("acme: error signing eab content: %w", err)
	}

	accMsg.ExternalAccountBinding = eabJWS

	return a.New(accMsg)
}

// Get retrieves an account.
func (a *AccountService) Get(accountURL string) (acme.Account, error) {
	if accountURL == "" {
		return acme.Account{}, errEmptyURL("account", "get")
	}

	var account acme.Account

	if _, err := a.core.postAsGet(accountURL, &account); err != nil {
		return acme.Account{}, err
	}

	return account, nil
}

// Update updates an account.
func (a *AccountService) Update(accountURL string, req acme.Account) (acme.Account, error) {
	if accountURL == "" {
		return acme.Account{}, errEmptyURL("account", "update")
	}

	var account acme.Account

	if _, err := a.core.post(accountURL, req, &account); err != nil {
		return acme.Account{}, err
	}

	return account, nil
}

// Deactivate deactivates an account.
func (a *AccountService) Deactivate(accountURL string) error {
	if accountURL == "" {
		return errEmptyURL("account", "deactivate")
	}

	req := acme.Account{Status: acme.StatusDeactivated}

	resp, err := a.core.post(accountURL, req, nil)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}

	return err
}

func decodeEABHmac(hmacEncoded string) ([]byte, error) {
	hmacKey, errRaw := base64.RawURLEncoding.DecodeString(hmacEncoded)
	if errRaw == nil {
		return hmacKey, nil
	}

	hmacKey, errPadded := base64.URLEncoding.DecodeString(hmacEncoded)
	if errPadded == nil {
		return hmacKey, nil
	}

	return nil, fmt.Errorf("acme: could not decode hmac key: %w", errors.Join(errRaw, errPadded))
}
