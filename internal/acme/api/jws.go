package api

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
)

// JSON Web Signature algorithm names supported for account keys.
const (
	algRS256 = "RS256"
	algES256 = "ES256"
	algES384 = "ES384"
	algES512 = "ES512"
	algHS256 = "HS256"
)

// jwsSigner creates flattened JSON serializations of JWS objects.
type jwsSigner struct {
	privateKey crypto.PrivateKey
	kid        string
	nonces     *nonceManager
}

// setKID sets the account key identifier (the account URL).
func (j *jwsSigner) setKID(kid string) {
	j.kid = kid
}

// sign creates a flattened JWS for an ACME request.
func (j *jwsSigner) sign(url string, payload []byte) ([]byte, error) {
	protected := map[string]any{
		"alg": mustAlgorithm(j.privateKey),
		"url": url,
	}

	nonce, err := j.nonces.nonce()
	if err != nil {
		return nil, fmt.Errorf("failed to get nonce: %w", err)
	}

	protected["nonce"] = nonce

	if j.kid == "" {
		jwk, err := publicJWKJSON(j.privateKey)
		if err != nil {
			return nil, err
		}

		protected["jwk"] = json.RawMessage(jwk)
	} else {
		protected["kid"] = j.kid
	}

	return signFlat(protected, payload, j.privateKey)
}

// signEAB creates a flattened HMAC JWS for an external account binding.
func (j *jwsSigner) signEAB(url, kid string, hmacKey, payload []byte) ([]byte, error) {
	protected := map[string]any{
		"alg": algHS256,
		"kid": kid,
		"url": url,
	}

	return signFlatHMAC(protected, payload, hmacKey)
}

// keyAuthorization returns token + "." + base64url(SHA-256(JWK thumbprint)).
func (j *jwsSigner) keyAuthorization(token string) (string, error) {
	thumbprint, err := jwkThumbprint(j.privateKey)
	if err != nil {
		return "", err
	}

	return token + "." + base64.RawURLEncoding.EncodeToString(thumbprint), nil
}

// signFlat serializes and signs a JWS using the account key.
func signFlat(protected map[string]any, payload []byte, key crypto.PrivateKey) ([]byte, error) {
	headerJSON, err := json.Marshal(protected)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal JWS protected header: %w", err)
	}

	protectedB64 := base64.RawURLEncoding.EncodeToString(headerJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payload)
	signingInput := []byte(protectedB64 + "." + payloadB64)

	signature, err := signBytes(key, signingInput)
	if err != nil {
		return nil, err
	}

	return marshalFlatJWS(protectedB64, payloadB64, signature)
}

// signFlatHMAC serializes and signs an EAB JWS with HMAC-SHA256.
func signFlatHMAC(protected map[string]any, payload, key []byte) ([]byte, error) {
	headerJSON, err := json.Marshal(protected)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal JWS protected header: %w", err)
	}

	protectedB64 := base64.RawURLEncoding.EncodeToString(headerJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payload)

	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(protectedB64 + "." + payloadB64))

	return marshalFlatJWS(protectedB64, payloadB64, mac.Sum(nil))
}

func marshalFlatJWS(protected, payload string, signature []byte) ([]byte, error) {
	serialized, err := json.Marshal(struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}{
		Protected: protected,
		Payload:   payload,
		Signature: base64.RawURLEncoding.EncodeToString(signature),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal JWS: %w", err)
	}

	return serialized, nil
}

func signBytes(key crypto.PrivateKey, input []byte) ([]byte, error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		alg := algorithmForCurve(k.Curve)
		digest := hashDigest(alg, input)
		if digest == nil {
			return nil, fmt.Errorf("unsupported ECDSA curve: %s", k.Curve.Params().Name)
		}

		r, s, err := ecdsa.Sign(rand.Reader, k, digest)
		if err != nil {
			return nil, fmt.Errorf("failed to sign JWS: %w", err)
		}

		size := (k.Curve.Params().BitSize + 7) / 8
		signature := make([]byte, size*2)
		r.FillBytes(signature[:size])
		s.FillBytes(signature[size:])

		return signature, nil

	case *rsa.PrivateKey:
		digest := hashDigest(algRS256, input)

		signature, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest)
		if err != nil {
			return nil, fmt.Errorf("failed to sign JWS: %w", err)
		}

		return signature, nil

	default:
		return nil, fmt.Errorf("unsupported account key type %T (expected *rsa.PrivateKey or *ecdsa.PrivateKey)", key)
	}
}

func mustAlgorithm(key crypto.PrivateKey) string {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		return algorithmForCurve(k.Curve)
	case *rsa.PrivateKey:
		return algRS256
	default:
		return ""
	}
}

func algorithmForCurve(curve elliptic.Curve) string {
	switch curve.Params().BitSize {
	case 256:
		return algES256
	case 384:
		return algES384
	case 521:
		return algES512
	default:
		return ""
	}
}

func hashDigest(alg string, input []byte) []byte {
	switch alg {
	case algES256, algRS256:
		sum := sha256.Sum256(input)
		return sum[:]
	case algES384:
		sum := sha512.Sum384(input)
		return sum[:]
	case algES512:
		sum := sha512.Sum512(input)
		return sum[:]
	default:
		return nil
	}
}

// publicJWK returns the public JSON Web Key members of an account private key.
func publicJWK(key crypto.PrivateKey) (map[string]string, error) {
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		crv := curveName(k.Curve)
		if crv == "" {
			return nil, fmt.Errorf("unsupported ECDSA curve: %s", k.Curve.Params().Name)
		}

		size := (k.Curve.Params().BitSize + 7) / 8
		x := make([]byte, size)
		y := make([]byte, size)
		k.X.FillBytes(x)
		k.Y.FillBytes(y)

		return map[string]string{
			"crv": crv,
			"kty": "EC",
			"x":   base64.RawURLEncoding.EncodeToString(x),
			"y":   base64.RawURLEncoding.EncodeToString(y),
		}, nil

	case *rsa.PrivateKey:
		return rsaPublicJWK(&k.PublicKey)

	default:
		return nil, fmt.Errorf("unsupported account key type %T (expected *rsa.PrivateKey or *ecdsa.PrivateKey)", key)
	}
}

func rsaPublicJWK(key *rsa.PublicKey) (map[string]string, error) {
	if key == nil || key.N == nil {
		return nil, errors.New("invalid RSA public key")
	}

	exponent := big.NewInt(int64(key.E))

	return map[string]string{
		"e":   base64.RawURLEncoding.EncodeToString(exponent.Bytes()),
		"kty": "RSA",
		"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
	}, nil
}

func curveName(curve elliptic.Curve) string {
	switch curve.Params().BitSize {
	case 256:
		return "P-256"
	case 384:
		return "P-384"
	case 521:
		return "P-521"
	default:
		return ""
	}
}

// publicJWKJSON returns the JSON encoding of the public JWK.
func publicJWKJSON(key crypto.PrivateKey) ([]byte, error) {
	jwk, err := publicJWK(key)
	if err != nil {
		return nil, err
	}

	data, err := json.Marshal(jwk)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal JWK: %w", err)
	}

	return data, nil
}

// jwkThumbprint computes the RFC 7638 SHA-256 thumbprint of the account key.
func jwkThumbprint(key crypto.PrivateKey) ([]byte, error) {
	jwk, err := publicJWK(key)
	if err != nil {
		return nil, err
	}

	// encoding/json sorts map keys lexicographically, which is exactly the
	// canonical member ordering required by RFC 7638.
	canonical, err := json.Marshal(jwk)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal JWK thumbprint input: %w", err)
	}

	sum := sha256.Sum256(canonical)
	return sum[:], nil
}
