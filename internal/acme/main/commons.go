// Package acme contains the ACME v2 objects shared by the client implementation.
//
// The definitions in this package follow RFC 8555
// (https://www.rfc-editor.org/rfc/rfc8555.html) and keep the JSON field names
// used by the previous ACME client so existing server-side payloads remain
// compatible.
package acme

import (
	"encoding/json"
	"time"
)

// ACME status values of Account, Order, Authorization and Challenge objects.
// See https://www.rfc-editor.org/rfc/rfc8555.html#section-7.1.6 for details.
const (
	StatusDeactivated = "deactivated"
	StatusExpired     = "expired"
	StatusInvalid     = "invalid"
	StatusPending     = "pending"
	StatusProcessing  = "processing"
	StatusReady       = "ready"
	StatusRevoked     = "revoked"
	StatusUnknown     = "unknown"
	StatusValid       = "valid"
)

// CRL reason codes as defined in RFC 5280.
// https://datatracker.ietf.org/doc/html/rfc5280#section-5.3.1
const (
	CRLReasonUnspecified          uint = 0
	CRLReasonKeyCompromise        uint = 1
	CRLReasonCACompromise         uint = 2
	CRLReasonAffiliationChanged   uint = 3
	CRLReasonSuperseded           uint = 4
	CRLReasonCessationOfOperation uint = 5
	CRLReasonCertificateHold      uint = 6
	CRLReasonRemoveFromCRL        uint = 8
	CRLReasonPrivilegeWithdrawn   uint = 9
	CRLReasonAACompromise         uint = 10
)

// Directory is the ACME directory object.
// - https://www.rfc-editor.org/rfc/rfc8555.html#section-7.1.1
// - https://www.rfc-editor.org/rfc/rfc9773.html
type Directory struct {
	NewNonceURL   string `json:"newNonce"`
	NewAccountURL string `json:"newAccount"`
	NewOrderURL   string `json:"newOrder"`
	NewAuthzURL   string `json:"newAuthz"`
	RevokeCertURL string `json:"revokeCert"`
	KeyChangeURL  string `json:"keyChange"`
	Meta          Meta   `json:"meta"`
	RenewalInfo   string `json:"renewalInfo"`
}

// Meta is the ACME meta object (related to Directory).
// - https://www.rfc-editor.org/rfc/rfc8555.html#section-7.1.1
type Meta struct {
	// termsOfService (optional, string):
	// A URL identifying the current terms of service.
	TermsOfService string `json:"termsOfService"`

	// website (optional, string):
	// An HTTP or HTTPS URL locating a website providing more information about the ACME server.
	Website string `json:"website"`

	// caaIdentities (optional, array of string):
	// The hostnames that the ACME server recognizes as referring to itself for the purposes of CAA record validation.
	CaaIdentities []string `json:"caaIdentities"`

	// externalAccountRequired (optional, boolean):
	// If this field is present and set to "true", then the CA requires that all new-account requests
	// include an "externalAccountBinding" field associating the new account with an external account.
	ExternalAccountRequired bool `json:"externalAccountRequired"`

	// profiles (optional, object):
	// A map of profile names to human-readable descriptions of those profiles.
	// https://www.ietf.org/id/draft-ietf-acme-profiles-00.html#section-3
	Profiles map[string]string `json:"profiles"`
}

// ExtendedAccount is an Account extended with the value of the Location response header.
type ExtendedAccount struct {
	Account

	// Contains the value of the response header `Location`.
	Location string `json:"-"`
}

// Account is the ACME account object.
// - https://www.rfc-editor.org/rfc/rfc8555.html#section-7.1.2
// - https://www.rfc-editor.org/rfc/rfc8555.html#section-7.3
type Account struct {
	// status (required, string): "valid", "deactivated", and "revoked".
	Status string `json:"status,omitempty"`

	// contact (optional, array of string): URLs the server can use to contact the client.
	Contact []string `json:"contact,omitempty"`

	// termsOfServiceAgreed (optional, boolean).
	TermsOfServiceAgreed bool `json:"termsOfServiceAgreed,omitempty"`

	// orders (required, string): a URL from which the list of orders can be fetched.
	Orders string `json:"orders,omitempty"`

	// onlyReturnExisting (optional, boolean): do not create a new account if one does not exist.
	OnlyReturnExisting bool `json:"onlyReturnExisting,omitempty"`

	// externalAccountBinding (optional, object).
	ExternalAccountBinding json.RawMessage `json:"externalAccountBinding,omitempty"`
}

// ExtendedOrder is an Order extended with the value of the Location response header.
type ExtendedOrder struct {
	Order

	// The order URL, contains the value of the response header `Location`.
	Location string `json:"-"`
}

// Order is the ACME order object.
// - https://www.rfc-editor.org/rfc/rfc8555.html#section-7.1.3
type Order struct {
	// status (required, string): "pending", "ready", "processing", "valid", and "invalid".
	Status string `json:"status,omitempty"`

	// expires (optional, string): RFC 3339 timestamp.
	Expires string `json:"expires,omitempty"`

	// identifiers (required, array of object).
	Identifiers []Identifier `json:"identifiers"`

	// profile (optional, string): the profile used to affect issuance.
	// https://www.ietf.org/id/draft-ietf-acme-profiles-00.html#section-4
	Profile string `json:"profile,omitempty"`

	// notBefore (optional, string): RFC 3339 timestamp.
	NotBefore string `json:"notBefore,omitempty"`

	// notAfter (optional, string): RFC 3339 timestamp.
	NotAfter string `json:"notAfter,omitempty"`

	// error (optional, object): problem document describing an order error.
	Error *ProblemDetails `json:"error,omitempty"`

	// authorizations (required, array of string): authorization URLs.
	Authorizations []string `json:"authorizations,omitempty"`

	// finalize (required, string): URL used to finalize the order.
	Finalize string `json:"finalize,omitempty"`

	// certificate (optional, string): URL of the issued certificate.
	Certificate string `json:"certificate,omitempty"`

	// replaces (optional, string): identifier of a previously-issued certificate to replace.
	// - https://www.rfc-editor.org/rfc/rfc9773.html#section-5
	Replaces string `json:"replaces,omitempty"`
}

// Err returns the problem document attached to the order, if any.
func (r *Order) Err() error {
	if r.Error != nil {
		return r.Error
	}

	return nil
}

// Authorization is the ACME authorization object.
// - https://www.rfc-editor.org/rfc/rfc8555.html#section-7.1.4
type Authorization struct {
	// status (required, string).
	Status string `json:"status"`

	// expires (optional, string): RFC 3339 timestamp.
	Expires time.Time `json:"expires,omitzero"`

	// identifier (required, object).
	Identifier Identifier `json:"identifier"`

	// challenges (required, array of objects).
	Challenges []Challenge `json:"challenges,omitempty"`

	// wildcard (optional, boolean).
	Wildcard bool `json:"wildcard,omitempty"`
}

// ExtendedChallenge is a Challenge extended with response header values.
type ExtendedChallenge struct {
	Challenge

	// Contains the value of the response header `Retry-After`.
	RetryAfter string `json:"-"`
	// Contains the value of the `Link` header with rel="up".
	AuthorizationURL string `json:"-"`
}

// Challenge is the ACME challenge object.
// - https://www.rfc-editor.org/rfc/rfc8555.html#section-7.1.5
// - https://www.rfc-editor.org/rfc/rfc8555.html#section-8
type Challenge struct {
	// type (required, string): the type of challenge.
	Type string `json:"type"`

	// url (required, string): the URL to which a response can be posted.
	URL string `json:"url"`

	// status (required, string): "pending", "processing", "valid", and "invalid".
	Status string `json:"status"`

	// validated (optional, string): RFC 3339 timestamp.
	Validated time.Time `json:"validated,omitzero"`

	// error (optional, object): problem document describing a challenge error.
	Error *ProblemDetails `json:"error,omitempty"`

	// token (required, string): a random value uniquely identifying the challenge.
	Token string `json:"token"`

	// tokenPath (optional, string): 零信 ZoTrus 扩展字段，表示验证记录名称。
	// 标准 ACME 服务端不会返回该字段。
	TokenPath string `json:"tokenPath,omitempty"`

	// tokenType (optional, string): 零信 ZoTrus 扩展字段，表示验证记录类型。
	// 标准 ACME 服务端不会返回该字段。
	TokenType string `json:"tokenType,omitempty"`

	// keyAuthorization (optional, string).
	KeyAuthorization string `json:"keyAuthorization"`
}

// Err returns the problem document attached to the challenge, if any.
func (c *Challenge) Err() error {
	if c.Error != nil {
		return c.Error
	}

	return nil
}

// Identifier is the ACME identifier object.
// - https://www.rfc-editor.org/rfc/rfc8555.html#section-9.7.7
type Identifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`

	// ChallengeType 是部分 CA（例如零信 ZoTrus）使用的扩展字段，
	// 用于在创建订单时指定期望的挑战类型。标准 ACME 服务端会忽略
	// 该字段，因此只在需要时填充。
	ChallengeType string `json:"challengeType,omitempty"`
}

// CSRMessage is a certificate signing request message.
// - https://www.rfc-editor.org/rfc/rfc8555.html#section-7.4
type CSRMessage struct {
	// csr (required, string): base64url-encoded DER CSR.
	Csr string `json:"csr"`
}

// RevokeCertMessage is a certificate revocation message.
// - https://www.rfc-editor.org/rfc/rfc8555.html#section-7.6
// - https://www.rfc-editor.org/rfc/rfc5280.html#section-5.3.1
type RevokeCertMessage struct {
	// certificate (required, string): base64url-encoded DER certificate.
	Certificate string `json:"certificate"`

	// reason (optional, int).
	Reason *uint `json:"reason,omitempty"`
}

// RawCertificate holds the raw PEM data of a certificate and its issuer.
type RawCertificate struct {
	Cert   []byte
	Issuer []byte
}

// Window is a window of time.
type Window struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// RenewalInfoResponse is the response to GET requests made to the renewalInfo endpoint.
// - https://www.rfc-editor.org/rfc/rfc9773.html
type RenewalInfoResponse struct {
	SuggestedWindow Window `json:"suggestedWindow"`
	ExplanationURL  string `json:"explanationURL"`
}

// RenewalInfoUpdateRequest is the JWS payload for POST requests made to the renewalInfo endpoint.
// - https://www.rfc-editor.org/rfc/rfc9773.html#section-4.2
type RenewalInfoUpdateRequest struct {
	CertID   string `json:"certID"`
	Replaced bool   `json:"replaced"`
}
