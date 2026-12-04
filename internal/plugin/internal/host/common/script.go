package common

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	pluginexec "lactssl/internal/plugin/internal/runtime/exec"
)

// LuaExtension 是脚本型插件的文件扩展名。
const LuaExtension = ".lua"

// LuaRunner 可覆盖 Lua runner 程序路径，主要供测试注入。
// 为空时使用主程序自身。
var LuaRunner string

// IsLuaScript 判断插件文件是否为 Lua 脚本。
func IsLuaScript(path string) bool {
	return strings.EqualFold(filepath.Ext(path), LuaExtension)
}

// LuaCommand 返回运行脚本所需的程序与参数。
// 使用主程序自身的 __lua_run 隐藏子命令，避免额外发布一个 runner 二进制。
func LuaCommand(script, action string) (executable string, args []string, absolute string, err error) {
	executable = strings.TrimSpace(LuaRunner)
	if executable == "" {
		executable = strings.TrimSpace(os.Getenv("LACTSSL_LITE_LUA_RUNNER"))
	}
	if executable == "" {
		executable, err = os.Executable()
		if err != nil {
			return "", nil, "", err
		}
	}
	absolute, err = filepath.Abs(script)
	if err != nil {
		return "", nil, "", err
	}
	return executable, []string{"__lua_run", absolute, action}, absolute, nil
}

// RunLua 在现有插件沙箱子进程中执行 Lua 脚本。
func RunLua(ctx context.Context, script, action string, stdin []byte, opts pluginexec.Options) (string, string, error) {
	executable, args, absolute, err := LuaCommand(script, action)
	if err != nil {
		return "", "", err
	}
	// 沙箱会把脚本当作只读文件；脚本本身不是宿主程序，不能依赖 argv[0] 规则。
	opts.Sandbox.ReadOnlyPaths = append(opts.Sandbox.ReadOnlyPaths, absolute)
	return pluginexec.Run(ctx, executable, args, stdin, opts)
}
