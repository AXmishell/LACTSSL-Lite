package luaplugin

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	contract "lactssl/internal/plugin/sdk/contract"

	glua "github.com/yuin/gopher-lua"
)

// contractModule 暴露 v2 契约为 Lua 脚本提供的少量辅助函数。
// 校验仍由宿主完成；这里只提供构造结构化错误和读取契约版本的便捷入口。
func contractModule(L *glua.LState) *glua.LTable {
	module := L.NewTable()
	module.RawSetString("schema", glua.LString(contract.Schema))
	module.RawSetString("error", L.NewFunction(safeFunction(func(L *glua.LState) int {
		code := strings.TrimSpace(L.CheckString(1))
		message := L.OptString(2, "")
		retryable := L.OptBool(3, false)
		table := L.NewTable()
		table.RawSetString("code", glua.LString(code))
		table.RawSetString("message", glua.LString(message))
		table.RawSetString("retryable", glua.LBool(retryable))
		L.Push(table)
		return 1
	})))
	module.RawSetString("version", L.NewFunction(safeFunction(func(L *glua.LState) int {
		raw := strings.TrimSpace(L.CheckString(1))
		version, err := contract.ParseVersion(raw)
		if err != nil {
			L.Push(glua.LNil)
			L.Push(glua.LString(err.Error()))
			return 2
		}
		table := L.NewTable()
		table.RawSetString("major", glua.LNumber(version.Major))
		table.RawSetString("minor", glua.LNumber(version.Minor))
		table.RawSetString("text", glua.LString(version.String()))
		L.Push(table)
		return 1
	})))
	return module
}

// contractErrorFromValue 把 Lua 返回的错误值转换为宿主可识别的错误。
// 字符串保持原文；table 支持 { code, message, retryable, details }。
func contractErrorFromValue(value glua.LValue) error {
	table, ok := value.(*glua.LTable)
	if !ok {
		message := glua.LVAsString(value)
		if strings.TrimSpace(message) == "" {
			message = value.String()
		}
		return fmt.Errorf("%s", message)
	}
	code := strings.TrimSpace(glua.LVAsString(table.RawGetString("code")))
	message := strings.TrimSpace(glua.LVAsString(table.RawGetString("message")))
	if code == "" && message == "" {
		return fmt.Errorf("%s", glua.LVAsString(value))
	}
	result := &contract.Error{
		Code:      code,
		Message:   message,
		Retryable: glua.LVAsBool(table.RawGetString("retryable")),
	}
	if details, ok := luaToGo(table.RawGetString("details")).(map[string]any); ok {
		result.Details = details
	}
	return result
}

// Describe 读取脚本的 v2 清单与已实现的方法名，不注册任何网络能力。
// 输出格式：{"manifest":{...},"methods":["deploy","verify"]}
func Describe(ctx context.Context, scriptPath string, cfg Config) ([]byte, error) {
	cfg = cfg.normalized()
	cfg.AllowNetwork = false
	cfg.Permissions = nil
	rt := &runtime{config: cfg, script: scriptPath}

	var out []byte
	var runErr error
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				runErr = fmt.Errorf("Lua 运行时 panic: %v", recovered)
			}
		}()
		runCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
		defer cancel()
		L, err := rt.newState(runCtx)
		if err != nil {
			runErr = err
			return
		}
		defer L.Close()
		plugin, err := rt.loadPlugin(L)
		if err != nil {
			runErr = err
			return
		}
		value := plugin.RawGetString("manifest")
		if value == glua.LNil {
			runErr = fmt.Errorf("脚本未声明 plugin.manifest")
			return
		}
		if fn, ok := value.(*glua.LFunction); ok {
			L.Push(fn)
			if err := L.PCall(0, 1, nil); err != nil {
				runErr = err
				return
			}
			value = L.Get(-1)
			L.Pop(1)
		}
		manifest, err := encodeLuaToJSON(value)
		if err != nil {
			runErr = err
			return
		}
		payload := map[string]any{
			"manifest": json.RawMessage(manifest),
			"methods":  methodNames(plugin),
		}
		out, runErr = json.Marshal(payload)
	}()
	return out, runErr
}

// methodNames 返回插件 table 中实现的方法名，包含 actions 子表。
func methodNames(plugin *glua.LTable) []string {
	seen := map[string]bool{}
	collect := func(table *glua.LTable) {
		table.ForEach(func(key, value glua.LValue) {
			name, ok := key.(glua.LString)
			if !ok {
				return
			}
			if _, isFunction := value.(*glua.LFunction); !isFunction {
				return
			}
			if name == "manifest" {
				return
			}
			seen[string(name)] = true
		})
	}
	collect(plugin)
	if actions, ok := plugin.RawGetString("actions").(*glua.LTable); ok {
		collect(actions)
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
