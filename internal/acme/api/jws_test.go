package api

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
)

// rfc7638ExampleKey is the RSA public key from the RFC 7638 example.
const (
	rfc7638N = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
	rfc7638E = "AQAB"
)

func TestJWKThumbprintRFC7638Vector(t *testing.T) {
	nBytes, err := base64.RawURLEncoding.DecodeString(rfc7638N)
	if err != nil {
		t.Fatalf("decode modulus: %v", err)
	}

	key := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: 65537}}

	thumbprint, err := jwkThumbprint(key)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}

	const want = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"

	if got := base64.RawURLEncoding.EncodeToString(thumbprint); got != want {
		t.Errorf("thumbprint = %q, want %q", got, want)
	}

	authorization, err := (&jwsSigner{privateKey: key}).keyAuthorization("token-value")
	if err != nil {
		t.Fatalf("key authorization: %v", err)
	}

	if wantAuth := "token-value." + want; authorization != wantAuth {
		t.Errorf("key authorization = %q, want %q", authorization, wantAuth)
	}
}

func TestKeyAuthorizationWholeKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	authorization, err := (&jwsSigner{privateKey: key}).keyAuthorization("abc123")
	if err != nil {
		t.Fatalf("key authorization: %v", err)
	}

	prefix, thumbprint, ok := strings.Cut(authorization, ".")
	if !ok || prefix != "abc123" {
		t.Fatalf("unexpected key authorization: %q", authorization)
	}

	decoded, err := base64.RawURLEncoding.DecodeString(thumbprint)
	if err != nil {
		t.Fatalf("thumbprint is not base64url: %v", err)
	}

	if len(decoded) != sha256.Size {
		t.Errorf("thumbprint length = %d, want %d", len(decoded), sha256.Size)
	}
}

func TestSignFlat(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 key: %v", err)
	}

	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-521 key: %v", err)
	}

	tests := []struct {
		name string
		key  crypto.PrivateKey
		alg  string
	}{
		{name: "RSA", key: rsaKey, alg: algRS256},
		{name: "P-256", key: p256, alg: algES256},
		{name: "P-384", key: p384, alg: algES384},
		{name: "P-521", key: p521, alg: algES512},
	}

	payload := []byte(`{"hello":"world"}`)

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			raw, err := signFlat(map[string]any{"alg": test.alg, "url": "https://ca.example/new-order"}, payload, test.key)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}

			var body jwsBody
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Fatalf("unmarshal JWS: %v", err)
			}

			header := decodeProtected(t, body)

			if header["alg"] != test.alg {
				t.Errorf("alg = %v, want %v", header["alg"], test.alg)
			}

			if header["url"] != "https://ca.example/new-order" {
				t.Errorf("url = %v", header["url"])
			}

			if got := decodePayload(t, body); string(got) != string(payload) {
				t.Errorf("payload = %q", got)
			}

			signature, err := base64.RawURLEncoding.DecodeString(body.Signature)
			if err != nil {
				t.Fatalf("decode signature: %v", err)
			}

			input := []byte(body.Protected + "." + body.Payload)

			switch key := test.key.(type) {
			case *rsa.PrivateKey:
				digest := sha256.Sum256(input)

				if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature); err != nil {
					t.Errorf("verify RSA signature: %v", err)
				}

			case *ecdsa.PrivateKey:
				var digest []byte

				switch test.alg {
				case algES256:
					sum := sha256.Sum256(input)
					digest = sum[:]
				case algES384:
					sum := sha512.Sum384(input)
					digest = sum[:]
				case algES512:
					sum := sha512.Sum512(input)
					digest = sum[:]
				}

				size := (key.Curve.Params().BitSize + 7) / 8
				if len(signature) != size*2 {
					t.Fatalf("signature length = %d, want %d", len(signature), size*2)
				}

				r := new(big.Int).SetBytes(signature[:size])
				s := new(big.Int).SetBytes(signature[size:])

				if !ecdsa.Verify(&key.PublicKey, digest, r, s) {
					t.Error("ECDSA signature does not verify")
				}
			}
		})
	}
}

func TestPublicJWKShapes(t *testing.T) {
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-521 key: %v", err)
	}

	jwk, err := publicJWK(p521)
	if err != nil {
		t.Fatalf("public JWK: %v", err)
	}

	if jwk["kty"] != "EC" || jwk["crv"] != "P-521" {
		t.Errorf("unexpected JWK: %v", jwk)
	}

	for _, member := range []string{"x", "y"} {
		decoded, err := base64.RawURLEncoding.DecodeString(jwk[member])
		if err != nil {
			t.Fatalf("decode %s: %v", member, err)
		}

		if len(decoded) != 66 {
			t.Errorf("%s length = %d, want 66", member, len(decoded))
		}
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	rsaJWK, err := publicJWK(rsaKey)
	if err != nil {
		t.Fatalf("public RSA JWK: %v", err)
	}

	if rsaJWK["kty"] != "RSA" || rsaJWK["e"] != "AQAB" || rsaJWK["n"] == "" {
		t.Errorf("unexpected RSA JWK: %v", rsaJWK)
	}
}

func TestUnsupportedKeyType(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}

	if _, err := signFlat(map[string]any{"alg": "EdDSA"}, []byte("payload"), privateKey); err == nil {
		t.Fatal("expected an error for an unsupported key type")
	}

	if _, err := publicJWK(privateKey); err == nil {
		t.Fatal("expected an error for an unsupported key type")
	}
}
