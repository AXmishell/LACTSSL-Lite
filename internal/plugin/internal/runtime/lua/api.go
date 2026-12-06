package luaplugin

import (
	"strconv"
	"strings"

	glua "github.com/yuin/gopher-lua"
)

func (r *runtime) registerAPI(L *glua.LState) {
	logf := L.NewFunction(safeFunction(func(L *glua.LState) int {
		level := strings.ToLower(strings.TrimSpace(L.OptString(1, "info")))
		message := L.OptString(2, "")
		if r.config.Logf != nil {
			r.config.Logf(level, message)
		}
		return 0
	}))
	L.SetGlobal("__lactssl_logf", logf)

	root := L.NewTable()
	root.RawSetString("json", r.jsonModule(L))
	root.RawSetString("encoding", encodingModule(L))
	root.RawSetString("crypto", cryptoModule(L))
	root.RawSetString("log", logModule(L, logf))
	root.RawSetString("time", timeModule(L))
	root.RawSetString("otp", otpModule(L))
	root.RawSetString("util", utilModule(L))
	root.RawSetString("cfg", cfgModule(L))
	root.RawSetString("url", urlModule(L))
	root.RawSetString("acme", acmeModule(L))
	root.RawSetString("record", recordModule(L))
	root.RawSetString("contract", contractModule(L))
	// 网络能力（HTTP/DNS/通知/FTP/SMTP）只在执行阶段注册；
	// manifest 阶段 AllowNetwork=false，脚本不能借助任何协议发起出站连接。
	//
	// v2 契约模式下不再使用粗粒度的 AllowNetwork，而是按清单声明的权限逐项
	// 注册模块；旧脚本没有权限声明，继续走 AllowNetwork 的兼容路径。
	legacyNetwork := r.config.AllowNetwork && !r.config.ContractMode()
	allow := func(permissions ...string) bool {
		if legacyNetwork {
			return true
		}
		return r.config.HasPermission(permissions...)
	}
	if allow("network:http", "network:https", "network:private") {
		root.RawSetString("http", r.httpModule(L))
	}
	if allow("dns:read") {
		root.RawSetString("dns", dnsModule(L))
	}
	if allow("notify:send") {
		root.RawSetString("notify", notifyModule(L))
	}
	if allow("ftp") {
		root.RawSetString("ftp", ftpModule(L))
	}
	if allow("smtp") {
		root.RawSetString("smtp", smtpModule(L))
	}
	L.SetGlobal("lactssl", root)
}

func (r *runtime) jsonModule(L *glua.LState) *glua.LTable {
	module := L.NewTable()
	module.RawSetString("encode", L.NewFunction(safeFunction(func(L *glua.LState) int {
		L.Push(glua.LString(marshalLuaJSON(L, L.Get(1))))
		return 1
	})))
	module.RawSetString("decode", L.NewFunction(safeFunction(func(L *glua.LState) int {
		text := L.CheckString(1)
		value, err := decodeJSONToLua(L, text)
		if err != nil {
			L.Push(glua.LNil)
			L.Push(glua.LString(err.Error()))
			return 2
		}
		L.Push(value)
		return 1
	})))
	module.RawSetString("array", L.NewFunction(safeFunction(func(L *glua.LState) int {
		table, ok := L.Get(1).(*glua.LTable)
		if !ok {
			table = L.NewTable()
		}
		meta := L.NewTable()
		meta.RawSetString("__json_array", glua.LTrue)
		table.Metatable = meta
		L.Push(table)
		return 1
	})))
	module.RawSetString("object", L.NewFunction(safeFunction(func(L *glua.LState) int {
		table, ok := L.Get(1).(*glua.LTable)
		if !ok {
			table = L.NewTable()
		}
		meta := L.NewTable()
		meta.RawSetString("__json_object", glua.LTrue)
		table.Metatable = meta
		L.Push(table)
		return 1
	})))
	return module
}

func logModule(L *glua.LState, logf *glua.LFunction) *glua.LTable {
	module := L.NewTable()
	write := func(level string) glua.LGFunction {
		return safeFunction(func(L *glua.LState) int {
			L.Push(logf)
			L.Push(glua.LString(level))
			L.Push(glua.LString(L.OptString(1, "")))
			L.Call(2, 0)
			return 0
		})
	}
	for _, level := range []string{"debug", "info", "warn", "error"} {
		module.RawSetString(level, L.NewFunction(write(level)))
	}
	return module
}

func cfgModule(L *glua.LState) *glua.LTable {
	module := L.NewTable()
	module.RawSetString("string", L.NewFunction(safeFunction(func(L *glua.LState) int {
		table, ok := L.Get(1).(*glua.LTable)
		if !ok {
			L.Push(glua.LString(L.OptString(3, "")))
			return 1
		}
		L.Push(glua.LString(cfgString(L, table, L.CheckString(2), L.OptString(3, ""))))
		return 1
	})))
	module.RawSetString("int", L.NewFunction(safeFunction(func(L *glua.LState) int {
		table, ok := L.Get(1).(*glua.LTable)
		if !ok {
			L.Push(glua.LNumber(L.OptInt(3, 0)))
			return 1
		}
		L.Push(glua.LNumber(cfgInt(L, table, L.CheckString(2), L.OptInt(3, 0))))
		return 1
	})))
	module.RawSetString("bool", L.NewFunction(safeFunction(func(L *glua.LState) int {
		table, ok := L.Get(1).(*glua.LTable)
		if !ok {
			L.Push(glua.LFalse)
			return 1
		}
		L.Push(glua.LBool(cfgBool(table, L.CheckString(2))))
		return 1
	})))
	module.RawSetString("list", L.NewFunction(safeFunction(func(L *glua.LState) int {
		table, ok := L.Get(1).(*glua.LTable)
		if !ok {
			L.Push(L.NewTable())
			return 1
		}
		values := cfgList(table, L.CheckString(2))
		out := L.NewTable()
		for index, value := range values {
			out.RawSetInt(index+1, glua.LString(value))
		}
		L.Push(out)
		return 1
	})))
	return module
}

func cfgString(L *glua.LState, table *glua.LTable, key, fallback string) string {
	value := table.RawGetString(key)
	switch item := value.(type) {
	case glua.LString:
		if text := strings.TrimSpace(string(item)); text != "" {
			return text
		}
	case glua.LNumber:
		return strings.TrimSpace(value.String())
	case glua.LBool:
		if bool(item) {
			return "true"
		}
		return "false"
	}
	return fallback
}

func cfgInt(L *glua.LState, table *glua.LTable, key string, fallback int) int {
	text := cfgString(L, table, key, "")
	if text == "" {
		return fallback
	}
	number, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return fallback
	}
	return int(number)
}

func cfgBool(table *glua.LTable, key string) bool {
	switch item := table.RawGetString(key).(type) {
	case glua.LBool:
		return bool(item)
	case glua.LString:
		return strings.EqualFold(strings.TrimSpace(string(item)), "true")
	}
	return false
}

func cfgList(table *glua.LTable, key string) []string {
	value := table.RawGetString(key)
	switch item := value.(type) {
	case *glua.LTable:
		out := make([]string, 0, item.Len())
		for i := 1; i <= item.Len(); i++ {
			if text := strings.TrimSpace(item.RawGetInt(i).String()); text != "" {
				out = append(out, text)
			}
		}
		return out
	case glua.LString:
		parts := strings.FieldsFunc(string(item), func(r rune) bool {
			return r == ',' || r == ';' || r == '\n'
		})
		out := make([]string, 0, len(parts))
		for _, part := range parts {
			if text := strings.TrimSpace(part); text != "" {
				out = append(out, text)
			}
		}
		return out
	}
	return nil
}
