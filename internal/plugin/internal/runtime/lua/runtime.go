// Package luaplugin 提供官方插件的 Lua 运行时。
//
// 脚本以单文件形式分发，由主程序的 __lua_run 隐藏子命令在现有插件沙箱中
// 执行。脚本只能访问本包注册的 lactssl.* 能力，不开放 io/os/package/debug，
// 也不允许直接创建网络连接或读写文件。
package luaplugin

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	glua "github.com/yuin/gopher-lua"
)

const (
	// MaxScriptBytes 是单个 Lua 插件的最大体积。
	MaxScriptBytes = 2 << 20
	// DefaultTimeout 是单次脚本执行的兜底超时。
	DefaultTimeout = 60 * time.Second
)

// Config 控制一次脚本执行。
type Config struct {
	// Timeout 是单次执行超时；<=0 时使用 DefaultTimeout。
	Timeout time.Duration
	// AllowNetwork 控制是否注册网络模块；v2 契约模式下由 Permissions 决定。
	AllowNetwork bool
	// AllowPrivateNetwork 允许脚本访问回环/私网地址。
	AllowPrivateNetwork bool
	// Permissions 是 v2 插件声明的权限集合。非空时按权限注册宿主模块。
	Permissions []string
	// ContractSchema 非空表示按 v2 契约执行，权限优先于 AllowNetwork。
	ContractSchema string
	// Logf 接收脚本日志；为 nil 时丢弃。
	Logf func(level, message string)
	// MaxResponseBytes 是单次 HTTP 响应保留上限，<=0 时使用 1 MiB。
	MaxResponseBytes int64
}

// ContractMode 表示当前执行是否处于 v2 契约模式。
func (c Config) ContractMode() bool {
	return strings.TrimSpace(c.ContractSchema) != ""
}

// HasPermission 判断脚本是否声明了任一权限。
func (c Config) HasPermission(names ...string) bool {
	for _, name := range names {
		for _, permission := range c.Permissions {
			if permission == name {
				return true
			}
		}
	}
	return false
}

func (c Config) normalized() Config {
	if c.Timeout <= 0 {
		c.Timeout = DefaultTimeout
	}
	if c.MaxResponseBytes <= 0 {
		c.MaxResponseBytes = 1 << 20
	}
	return c
}

type runtime struct {
	config Config
	script string
}

// Execute 执行脚本的指定 action，并返回脚本的第一个返回值。
//
// 约定：脚本返回 (result, err)。err 为非 nil 字符串时视为执行失败；
// 其余返回值会转换为 Go 值，供 runner 编码为协议 JSON。
func Execute(ctx context.Context, scriptPath, action string, request map[string]any, cfg Config) (result any, err error) {
	cfg = cfg.normalized()
	rt := &runtime{config: cfg, script: scriptPath}
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("Lua 运行时 panic: %v", recovered)
		}
	}()

	runCtx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	L, err := rt.newState(runCtx)
	if err != nil {
		return nil, err
	}
	defer L.Close()

	plugin, err := rt.loadPlugin(L)
	if err != nil {
		return nil, err
	}
	return rt.callAction(L, plugin, action, request)
}

// Manifest 在无网络、无文件访问的受限状态中读取脚本清单。
func Manifest(ctx context.Context, scriptPath string, cfg Config) ([]byte, error) {
	cfg = cfg.normalized()
	cfg.AllowNetwork = false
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
			runErr = errors.New("脚本未声明 plugin.manifest")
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
		out, runErr = encodeLuaToJSON(value)
	}()
	return out, runErr
}

func (r *runtime) newState(ctx context.Context) (*glua.LState, error) {
	L := glua.NewState(glua.Options{
		SkipOpenLibs:        true,
		CallStackSize:       256,
		RegistrySize:        1024 * 16,
		RegistryMaxSize:     1024 * 64,
		RegistryGrowStep:    1024,
		MinimizeStackMemory: true,
	})
	L.SetContext(ctx)
	openLibraries(L)
	r.registerAPI(L)
	return L, nil
}

func openLibraries(L *glua.LState) {
	for _, lib := range []struct {
		name string
		fn   glua.LGFunction
	}{
		{glua.BaseLibName, glua.OpenBase},
		{glua.TabLibName, glua.OpenTable},
		{glua.StringLibName, glua.OpenString},
		{glua.MathLibName, glua.OpenMath},
	} {
		L.Push(L.NewFunction(lib.fn))
		L.Push(glua.LString(lib.name))
		L.Call(1, 0)
	}
	// 这些入口会读取磁盘或动态加载代码，插件不需要。
	for _, name := range []string{"dofile", "loadfile", "load", "loadstring", "require", "module"} {
		L.SetGlobal(name, glua.LNil)
	}
	// print 输出到 stdout 会污染协议 JSON，统一改写到 stderr 日志。
	printFn := L.NewFunction(func(L *glua.LState) int {
		parts := make([]string, 0, L.GetTop())
		for i := 1; i <= L.GetTop(); i++ {
			parts = append(parts, L.ToString(i))
		}
		L.GetGlobal("__lactssl_logf")
		if fn, ok := L.Get(-1).(*glua.LFunction); ok {
			L.Pop(1)
			L.Push(fn)
			L.Push(glua.LString("info"))
			L.Push(glua.LString(strings.Join(parts, "\t")))
			L.Call(2, 0)
		} else {
			L.Pop(1)
		}
		return 0
	})
	L.SetGlobal("print", printFn)
}

func (r *runtime) loadPlugin(L *glua.LState) (*glua.LTable, error) {
	data, err := os.ReadFile(r.script)
	if err != nil {
		return nil, fmt.Errorf("读取 Lua 插件失败: %w", err)
	}
	if len(data) > MaxScriptBytes {
		return nil, fmt.Errorf("Lua 插件超过 %d 字节", MaxScriptBytes)
	}
	chunk, err := L.Load(strings.NewReader(string(data)), r.script)
	if err != nil {
		return nil, fmt.Errorf("解析 Lua 插件失败: %w", err)
	}
	L.Push(chunk)
	if err := L.PCall(0, 1, nil); err != nil {
		return nil, fmt.Errorf("执行 Lua 插件失败: %w", err)
	}
	value := L.Get(-1)
	L.Pop(1)
	plugin, ok := value.(*glua.LTable)
	if !ok {
		return nil, errors.New("Lua 插件必须返回一个 table")
	}
	return plugin, nil
}

func (r *runtime) callAction(L *glua.LState, plugin *glua.LTable, action string, request map[string]any) (any, error) {
	fn := plugin.RawGetString(action)
	if fn == glua.LNil {
		if actions, ok := plugin.RawGetString("actions").(*glua.LTable); ok {
			fn = actions.RawGetString(action)
		}
	}
	if fn == glua.LNil {
		return nil, fmt.Errorf("Lua 插件未实现 action %q", action)
	}
	function, ok := fn.(*glua.LFunction)
	if !ok {
		return nil, fmt.Errorf("Lua 插件 action %q 不是函数", action)
	}

	ctxTable := goToLua(L, request)
	if ctxTable == glua.LNil {
		ctxTable = L.NewTable()
	}
	// 宿主下发的通用记录上下文：显式 record_* 优先，否则按 domain/key_auth
	// 计算标准 ACME DNS-01 记录。新脚本读取 ctx.record；同时注入全局
	// __lactssl_record，供只写两参的 lactssl.acme.challenge 旧脚本回退读取。
	if recordContext := buildRecordContext(request); recordContext != nil {
		if table, ok := ctxTable.(*glua.LTable); ok {
			table.RawSetString("record", goToLua(L, recordContext))
		}
		legacy := make(map[string]any, len(recordContext)+1)
		for key, value := range recordContext {
			legacy[key] = value
		}
		legacy["fqdn"] = recordContext["name"]
		L.SetGlobal("__lactssl_record", goToLua(L, legacy))
	}
	L.Push(function)
	L.Push(ctxTable)
	if err := L.PCall(1, 2, nil); err != nil {
		return nil, err
	}
	errValue := L.Get(-1)
	resultValue := L.Get(-2)
	L.Pop(2)
	if errValue != glua.LNil {
		return nil, contractErrorFromValue(errValue)
	}
	return luaToGo(resultValue), nil
}

// buildRecordContext 根据请求构造通用记录上下文 ctx.record。
//
// 显式 record_name 优先，描述宿主下发的任意记录（ZoTrus、CNAME 委派等）；
// 否则在 domain/key_auth 都存在时计算标准 ACME DNS-01 TXT 记录。
// 返回 nil 表示当前请求不包含记录上下文。
func buildRecordContext(request map[string]any) map[string]any {
	if request == nil {
		return nil
	}
	if recordName := strings.TrimSpace(requestString(request, "record_name")); recordName != "" {
		recordType := strings.ToUpper(strings.TrimSpace(requestString(request, "record_type")))
		if recordType == "" {
			recordType = "TXT"
		}
		return map[string]any{
			"name":          recordName,
			"fqdn":          strings.TrimRight(recordName, ".") + ".",
			"type":          recordType,
			"value":         requestString(request, "record_value"),
			"zone":          strings.TrimSpace(requestString(request, "record_zone")),
			"relative_name": requestString(request, "record_relative_name"),
			"ttl":           requestInt(request, "record_ttl"),
		}
	}
	domain := strings.TrimSpace(requestString(request, "domain"))
	keyAuth := requestString(request, "key_auth")
	if domain == "" || keyAuth == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(keyAuth))
	name := standardChallengeName(domain)
	return map[string]any{
		"name":          name,
		"fqdn":          name + ".",
		"type":          "TXT",
		"value":         base64.RawURLEncoding.EncodeToString(sum[:]),
		"zone":          "",
		"relative_name": "",
		"ttl":           0,
	}
}

// standardChallengeName 与 acmeclient 的 dns01RecordName 保持一致：
// 去掉通配符前缀与末尾的点，再拼上 _acme-challenge 前缀。
func standardChallengeName(domain string) string {
	domain = strings.TrimPrefix(strings.TrimSpace(domain), "*.")
	return "_acme-challenge." + trimTrailingDot(domain)
}

func trimTrailingDot(value string) string {
	return strings.TrimSuffix(strings.TrimSpace(value), ".")
}

func requestString(request map[string]any, key string) string {
	value, _ := request[key].(string)
	return value
}

func requestInt(request map[string]any, key string) int {
	switch value := request[key].(type) {
	case int:
		return value
	case int64:
		return int(value)
	case float64:
		return int(value)
	}
	return 0
}

// safeFunction 把 Go panic 转成 Lua 错误，避免恶意脚本通过异常输入拖垮宿主。
func safeFunction(fn glua.LGFunction) glua.LGFunction {
	return func(L *glua.LState) (result int) {
		defer func() {
			if recovered := recover(); recovered != nil {
				// 主动 RaiseError 产生的 ApiError 应原样上抛，保留清晰的错误信息。
				if _, ok := recovered.(*glua.ApiError); ok {
					panic(recovered)
				}
				L.RaiseError("宿主 API panic: %v", recovered)
			}
		}()
		return fn(L)
	}
}
