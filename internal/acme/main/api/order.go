package api

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"lactssl/internal/acme/main"
)

// OrderOptions is used to create an order (optional).
type OrderOptions struct {
	NotBefore time.Time
	NotAfter  time.Time

	// Profile is a string uniquely identifying the profile used to affect
	// issuance of the certificate requested by this order.
	// - https://www.ietf.org/id/draft-ietf-acme-profiles-00.html#section-4
	Profile string

	// ReplacesCertID is a string uniquely identifying a previously-issued
	// certificate which this order is intended to replace.
	// - https://www.rfc-editor.org/rfc/rfc9773.html#section-5
	ReplacesCertID string

	// ChallengeType 是零信 ZoTrus 等 CA 的扩展字段，随 dns 标识符一起发送。
	// 标准 ACME 服务端会忽略该字段；留空时不发送。
	ChallengeType string
}

// OrderService is the ACME order service.
type OrderService service

// New creates a new order.
func (o *OrderService) New(domains []string) (acme.ExtendedOrder, error) {
	return o.NewWithOptions(domains, nil)
}

// NewWithOptions creates a new order.
func (o *OrderService) NewWithOptions(domains []string, opts *OrderOptions) (acme.ExtendedOrder, error) {
	challengeType := ""
	if opts != nil {
		challengeType = strings.TrimSpace(opts.ChallengeType)
	}
	orderReq := acme.Order{Identifiers: createIdentifiers(domains, challengeType)}

	if opts != nil {
		if !opts.NotAfter.IsZero() {
			orderReq.NotAfter = opts.NotAfter.Format(time.RFC3339)
		}

		if !opts.NotBefore.IsZero() {
			orderReq.NotBefore = opts.NotBefore.Format(time.RFC3339)
		}

		if o.core.GetDirectory().RenewalInfo != "" {
			orderReq.Replaces = opts.ReplacesCertID
		}

		if opts.Profile != "" {
			orderReq.Profile = opts.Profile
		}
	}

	var order acme.Order

	resp, err := o.core.post(o.core.GetDirectory().NewOrderURL, orderReq, &order)
	if err != nil {
		var alreadyReplaced *acme.AlreadyReplacedError
		if !errors.As(err, &alreadyReplaced) {
			return acme.ExtendedOrder{}, err
		}

		// The server rejected the request because the identified certificate
		// has already been replaced: retry without the "replaces" field.
		// https://www.rfc-editor.org/rfc/rfc9773.html#section-5
		orderReq.Replaces = ""

		resp, err = o.core.post(o.core.GetDirectory().NewOrderURL, orderReq, &order)
		if err != nil {
			return acme.ExtendedOrder{}, err
		}
	}

	// Some ACME servers silently change the order identifiers. Deduplication
	// by the server is allowed, but any other change is an error.
	// https://www.rfc-editor.org/rfc/rfc8555#section-7.4
	if !sameIdentifiers(orderReq.Identifiers, order.Identifiers) {
		requested := slices.Clone(orderReq.Identifiers)
		returned := slices.Clone(order.Identifiers)

		slices.SortStableFunc(requested, compareIdentifier)
		slices.SortStableFunc(returned, compareIdentifier)

		return acme.ExtendedOrder{},
			fmt.Errorf("order identifiers have been modified by the ACME server (RFC8555 §7.4): %+v != %+v",
				requested, returned)
	}

	location := locationFromResponse(resp)

	return acme.ExtendedOrder{
		Order:    order,
		Location: location,
	}, nil
}

// Get gets an order.
func (o *OrderService) Get(orderURL string) (acme.ExtendedOrder, error) {
	if orderURL == "" {
		return acme.ExtendedOrder{}, errEmptyURL("order", "get")
	}

	var order acme.Order

	resp, err := o.core.postAsGet(orderURL, &order)
	if err != nil {
		return acme.ExtendedOrder{}, err
	}

	location := locationFromResponse(resp)

	return acme.ExtendedOrder{Order: order, Location: location}, nil
}

// UpdateForCSR updates an order for a CSR.
func (o *OrderService) UpdateForCSR(orderURL string, csr []byte) (acme.ExtendedOrder, error) {
	csrMsg := acme.CSRMessage{
		Csr: base64RawURL(csr),
	}

	var order acme.Order

	if _, err := o.core.post(orderURL, csrMsg, &order); err != nil {
		return acme.ExtendedOrder{}, err
	}

	if order.Status == acme.StatusInvalid {
		if orderErr := order.Err(); orderErr != nil {
			return acme.ExtendedOrder{}, fmt.Errorf("invalid order: %w", orderErr)
		}

		return acme.ExtendedOrder{}, fmt.Errorf("invalid order: status is %q", order.Status)
	}

	return acme.ExtendedOrder{Order: order}, nil
}
