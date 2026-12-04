package luaplugin

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/md5" // #nosec G501 -- 部分国内通知/云 API 仍要求 MD5 签名
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- 部分旧接口仍要求 SHA1
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"strings"

	glua "github.com/yuin/gopher-lua"
)

func cryptoModule(L *glua.LState) *glua.LTable {
	module := L.NewTable()
	module.RawSetString("sha256", L.NewFunction(safeFunction(func(L *glua.LState) int {
		sum := sha256.Sum256([]byte(L.CheckString(1)))
		L.Push(glua.LString(hex.EncodeToString(sum[:])))
		return 1
	})))
	module.RawSetString("sha1", L.NewFunction(safeFunction(func(L *glua.LState) int {
		sum := sha1.Sum([]byte(L.CheckString(1))) // #nosec G401
		L.Push(glua.LString(hex.EncodeToString(sum[:])))
		return 1
	})))
	module.RawSetString("md5", L.NewFunction(safeFunction(func(L *glua.LState) int {
		sum := md5.Sum([]byte(L.CheckString(1))) // #nosec G401
		L.Push(glua.LString(hex.EncodeToString(sum[:])))
		return 1
	})))
	module.RawSetString("md5_base64", L.NewFunction(safeFunction(func(L *glua.LState) int {
		sum := md5.Sum([]byte(L.CheckString(1))) // #nosec G401
		L.Push(glua.LString(base64.StdEncoding.EncodeToString(sum[:])))
		return 1
	})))
	module.RawSetString("hmac_sha256", L.NewFunction(safeFunction(func(L *glua.LState) int {
		mac := hmac.New(sha256.New, []byte(L.CheckString(1)))
		mac.Write([]byte(L.CheckString(2)))
		L.Push(glua.LString(hex.EncodeToString(mac.Sum(nil))))
		return 1
	})))
	module.RawSetString("hmac_sha256_base64", L.NewFunction(safeFunction(func(L *glua.LState) int {
		mac := hmac.New(sha256.New, []byte(L.CheckString(1)))
		mac.Write([]byte(L.CheckString(2)))
		L.Push(glua.LString(base64.StdEncoding.EncodeToString(mac.Sum(nil))))
		return 1
	})))
	module.RawSetString("hmac_sha1", L.NewFunction(safeFunction(func(L *glua.LState) int {
		mac := hmac.New(sha1.New, []byte(L.CheckString(1))) // #nosec G401
		mac.Write([]byte(L.CheckString(2)))
		L.Push(glua.LString(hex.EncodeToString(mac.Sum(nil))))
		return 1
	})))
	module.RawSetString("hmac_sha512", L.NewFunction(safeFunction(func(L *glua.LState) int {
		mac := hmac.New(sha512.New, []byte(L.CheckString(1)))
		mac.Write([]byte(L.CheckString(2)))
		L.Push(glua.LString(hex.EncodeToString(mac.Sum(nil))))
		return 1
	})))
	module.RawSetString("hmac_sha512_base64", L.NewFunction(safeFunction(func(L *glua.LState) int {
		mac := hmac.New(sha512.New, []byte(L.CheckString(1)))
		mac.Write([]byte(L.CheckString(2)))
		L.Push(glua.LString(base64.StdEncoding.EncodeToString(mac.Sum(nil))))
		return 1
	})))
	module.RawSetString("hmac_sha1_base64", L.NewFunction(safeFunction(func(L *glua.LState) int {
		mac := hmac.New(sha1.New, []byte(L.CheckString(1))) // #nosec G401
		mac.Write([]byte(L.CheckString(2)))
		L.Push(glua.LString(base64.StdEncoding.EncodeToString(mac.Sum(nil))))
		return 1
	})))
	module.RawSetString("hmac_sha1_base64url", L.NewFunction(safeFunction(func(L *glua.LState) int {
		mac := hmac.New(sha1.New, []byte(L.CheckString(1))) // #nosec G401
		mac.Write([]byte(L.CheckString(2)))
		L.Push(glua.LString(base64.URLEncoding.EncodeToString(mac.Sum(nil))))
		return 1
	})))
	module.RawSetString("rsa_sha256_sign", L.NewFunction(safeFunction(func(L *glua.LState) int {
		signature, err := rsaSHA256Sign(L.CheckString(1), []byte(L.CheckString(2)))
		if err != nil {
			L.Push(glua.LNil)
			L.Push(glua.LString(err.Error()))
			return 2
		}
		L.Push(glua.LString(base64.StdEncoding.EncodeToString(signature)))
		return 1
	})))
	module.RawSetString("rsa_sha512_sign", L.NewFunction(safeFunction(func(L *glua.LState) int {
		signature, err := rsaSHA512Sign(L.CheckString(1), []byte(L.CheckString(2)))
		if err != nil {
			L.Push(glua.LNil)
			L.Push(glua.LString(err.Error()))
			return 2
		}
		L.Push(glua.LString(base64.StdEncoding.EncodeToString(signature)))
		return 1
	})))
	module.RawSetString("ecdsa_sha256_sign", L.NewFunction(safeFunction(func(L *glua.LState) int {
		signature, err := ecdsaSHA256Sign(L.CheckString(1), []byte(L.CheckString(2)))
		if err != nil {
			L.Push(glua.LNil)
			L.Push(glua.LString(err.Error()))
			return 2
		}
		L.Push(glua.LString(base64.StdEncoding.EncodeToString(signature)))
		return 1
	})))
	module.RawSetString("constant_time_compare", L.NewFunction(safeFunction(func(L *glua.LState) int {
		left := []byte(L.CheckString(1))
		right := []byte(L.CheckString(2))
		L.Push(glua.LBool(len(left) == len(right) && subtle.ConstantTimeCompare(left, right) == 1))
		return 1
	})))
	module.RawSetString("random_hex", L.NewFunction(safeFunction(func(L *glua.LState) int {
		size := L.OptInt(1, 16)
		if size <= 0 || size > 256 {
			size = 16
		}
		buf := make([]byte, size)
		if _, err := rand.Read(buf); err != nil {
			L.Push(glua.LNil)
			L.Push(glua.LString(err.Error()))
			return 2
		}
		L.Push(glua.LString(hex.EncodeToString(buf)))
		return 1
	})))
	return module
}

func rsaSHA256Sign(privateKeyPEM string, data []byte) ([]byte, error) {
	key, err := parseRSAPrivateKey(privateKeyPEM)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(data)
	return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
}

func rsaSHA512Sign(privateKeyPEM string, data []byte) ([]byte, error) {
	key, err := parseRSAPrivateKey(privateKeyPEM)
	if err != nil {
		return nil, err
	}
	digest := sha512.Sum512(data)
	return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA512, digest[:])
}

func parseRSAPrivateKey(value string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(value)))
	if block == nil {
		return nil, errors.New("invalid PEM private key")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("PEM is not an RSA private key")
	}
	return key, nil
}

func ecdsaSHA256Sign(privateKeyPEM string, data []byte) ([]byte, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(privateKeyPEM)))
	if block == nil {
		return nil, errors.New("invalid PEM private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		if key, ecErr := x509.ParseECPrivateKey(block.Bytes); ecErr == nil {
			parsed = key
		} else {
			return nil, err
		}
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("PEM is not an ECDSA private key")
	}
	digest := sha256.Sum256(data)
	return ecdsa.SignASN1(rand.Reader, key, digest[:])
}
