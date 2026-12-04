package luaplugin

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"

	glua "github.com/yuin/gopher-lua"
)

func encodingModule(L *glua.LState) *glua.LTable {
	module := L.NewTable()
	module.RawSetString("base64_encode", L.NewFunction(safeFunction(func(L *glua.LState) int {
		L.Push(glua.LString(base64.StdEncoding.EncodeToString([]byte(L.CheckString(1)))))
		return 1
	})))
	module.RawSetString("base64_decode", L.NewFunction(safeFunction(func(L *glua.LState) int {
		data, err := base64.StdEncoding.DecodeString(L.CheckString(1))
		if err != nil {
			L.Push(glua.LNil)
			L.Push(glua.LString(err.Error()))
			return 2
		}
		L.Push(glua.LString(string(data)))
		return 1
	})))
	module.RawSetString("base64url_encode", L.NewFunction(safeFunction(func(L *glua.LState) int {
		L.Push(glua.LString(base64.RawURLEncoding.EncodeToString([]byte(L.CheckString(1)))))
		return 1
	})))
	module.RawSetString("base64url_decode", L.NewFunction(safeFunction(func(L *glua.LState) int {
		data, err := base64.RawURLEncoding.DecodeString(L.CheckString(1))
		if err != nil {
			L.Push(glua.LNil)
			L.Push(glua.LString(err.Error()))
			return 2
		}
		L.Push(glua.LString(string(data)))
		return 1
	})))
	module.RawSetString("hex_encode", L.NewFunction(safeFunction(func(L *glua.LState) int {
		L.Push(glua.LString(hex.EncodeToString([]byte(L.CheckString(1)))))
		return 1
	})))
	module.RawSetString("hex_decode", L.NewFunction(safeFunction(func(L *glua.LState) int {
		data, err := hex.DecodeString(L.CheckString(1))
		if err != nil {
			L.Push(glua.LNil)
			L.Push(glua.LString(err.Error()))
			return 2
		}
		L.Push(glua.LString(string(data)))
		return 1
	})))
	module.RawSetString("url_encode", L.NewFunction(safeFunction(func(L *glua.LState) int {
		L.Push(glua.LString(url.QueryEscape(L.CheckString(1))))
		return 1
	})))
	module.RawSetString("url_decode", L.NewFunction(safeFunction(func(L *glua.LState) int {
		text, err := url.QueryUnescape(L.CheckString(1))
		if err != nil {
			L.Push(glua.LNil)
			L.Push(glua.LString(err.Error()))
			return 2
		}
		L.Push(glua.LString(text))
		return 1
	})))
	module.RawSetString("url_path_escape", L.NewFunction(safeFunction(func(L *glua.LState) int {
		L.Push(glua.LString(url.PathEscape(L.CheckString(1))))
		return 1
	})))
	module.RawSetString("form_encode", L.NewFunction(safeFunction(func(L *glua.LState) int {
		values := url.Values{}
		for key, value := range tableStringMap(L, L.Get(1)) {
			values.Set(key, value)
		}
		L.Push(glua.LString(values.Encode()))
		return 1
	})))
	module.RawSetString("rfc3986_encode", L.NewFunction(safeFunction(func(L *glua.LState) int {
		L.Push(glua.LString(rfc3986Encode(L.CheckString(1), L.OptBool(2, true))))
		return 1
	})))
	return module
}

// rfc3986Encode 按 RFC 3986 对字符串做百分号编码，供云厂商签名使用。
func rfc3986Encode(value string, encodeSlash bool) string {
	var builder strings.Builder
	for _, char := range []byte(value) {
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9',
			char == '-', char == '_', char == '.', char == '~':
			builder.WriteByte(char)
		case char == '/' && !encodeSlash:
			builder.WriteByte(char)
		default:
			fmt.Fprintf(&builder, "%%%02X", char)
		}
	}
	return builder.String()
}
