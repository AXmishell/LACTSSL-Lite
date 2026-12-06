package api

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"

	"lactssl/internal/acme/main"
)

// CertificateService is the ACME certificate service.
type CertificateService service

// Get returns the certificate and the issuer certificate.
// 'bundle' is only applied to the returned certificate.
func (c *CertificateService) Get(certURL string, bundle bool) ([]byte, []byte, error) {
	cert, _, err := c.get(certURL, bundle)
	if err != nil {
		return nil, nil, err
	}

	return cert.Cert, cert.Issuer, nil
}

// GetAll returns the certificate and the alternate certificates.
// 'bundle' is only applied to the returned certificates.
func (c *CertificateService) GetAll(certURL string, bundle bool) (map[string]*acme.RawCertificate, error) {
	cert, headers, err := c.get(certURL, bundle)
	if err != nil {
		return nil, err
	}

	certs := map[string]*acme.RawCertificate{certURL: cert}

	base := certURL
	if headers != nil {
		// The URL of the "alternate" link relation.
		// - https://www.rfc-editor.org/rfc/rfc8555.html#section-7.4.2
		for _, alt := range getLinks(headers, "alternate") {
			altURL := resolveReference(base, alt)

			altCert, _, err := c.get(altURL, bundle)
			if err != nil {
				return nil, err
			}

			certs[altURL] = altCert
		}
	}

	return certs, nil
}

// Revoke revokes a certificate.
func (c *CertificateService) Revoke(req acme.RevokeCertMessage) error {
	revokeURL := c.core.GetDirectory().RevokeCertURL
	if revokeURL == "" {
		return errors.New("directory missing revoke certificate URL")
	}

	resp, err := c.core.post(revokeURL, req, nil)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}

	return err
}

// get returns the certificate and the response headers.
func (c *CertificateService) get(certURL string, bundle bool) (*acme.RawCertificate, http.Header, error) {
	if certURL == "" {
		return nil, nil, errEmptyURL("certificate", "get")
	}

	resp, err := c.core.retrievablePost(certURL, []byte{}, nil,
		withHeader("Accept", "application/pem-certificate-chain"))
	if err != nil {
		return nil, nil, err
	}

	defer resp.Body.Close()

	data, err := readLimited(resp.Body)
	if err != nil {
		return nil, resp.Header, err
	}

	cert, err := parseCertificateChain(data, bundle)
	if err != nil {
		return nil, resp.Header, err
	}

	return cert, resp.Header, nil
}

// parseCertificateChain extracts the certificate chain from PEM data.
// Only CERTIFICATE blocks are returned, and trailing garbage is rejected.
func parseCertificateChain(data []byte, bundle bool) (*acme.RawCertificate, error) {
	var blocks [][]byte

	rest := data

	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}

		rest = remaining

		if block.Type != "CERTIFICATE" {
			continue
		}

		encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})
		if encoded == nil {
			return nil, errors.New("failed to re-encode certificate")
		}

		blocks = append(blocks, encoded)
	}

	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("certificate response contains trailing garbage: %q", truncate(rest))
	}

	if len(blocks) == 0 {
		return nil, errors.New("certificate response does not contain a PEM certificate")
	}

	cert := bytes.Join(blocks, nil)
	issuer := bytes.Join(blocks[1:], nil)

	if !bundle {
		cert = blocks[0]
	}

	return &acme.RawCertificate{Cert: cert, Issuer: issuer}, nil
}
