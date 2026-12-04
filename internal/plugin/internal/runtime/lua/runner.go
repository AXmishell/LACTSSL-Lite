package luaplugin

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// Main 是 `lactssl __lua_run <script> <action>` 的入口。
// 它从 stdin 读取协议 JSON，把脚本结果写回 stdout。
func Main(args []string) int {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "用法: __lua_run <script.lua> <action>")
		return 2
	}
	script := args[0]
	action := strings.ToLower(strings.TrimSpace(args[1]))

	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 8<<20))
	if err != nil {
		fmt.Fprintf(os.Stderr, "读取插件请求失败: %v\n", err)
		return 1
	}
	request := map[string]any{}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &request); err != nil {
			fmt.Fprintf(os.Stderr, "解析插件请求失败: %v\n", err)
			return 1
		}
	}

	cfg := Config{
		Timeout:             scriptTimeout(),
		AllowNetwork:        action != "manifest",
		AllowPrivateNetwork: true,
		Logf: func(level, message string) {
			fmt.Fprintf(os.Stderr, "[lua:%s] %s\n", level, message)
		},
	}

	if action == "manifest" {
		output, err := Manifest(context.Background(), script, cfg)
		if err != nil {
			fmt.Fprintln(os.Stderr, err.Error())
			return 1
		}
		_, _ = os.Stdout.Write(output)
		_, _ = os.Stdout.Write([]byte("\n"))
		return 0
	}

	result, err := Execute(context.Background(), script, action, request, cfg)
	if err != nil {
		if action == "deploy" {
			writeJSON(map[string]any{"ok": false, "message": err.Error()})
			return 0
		}
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}

	switch action {
	case "deploy":
		if object, ok := result.(map[string]any); ok {
			if _, exists := object["ok"]; exists {
				writeJSON(object)
				break
			}
		}
		writeJSON(map[string]any{"ok": true})
	case "send":
		writeJSON(map[string]any{"ok": true})
	case "verify":
		writeVerify(result)
	case "options":
		writeOptions(result)
	case "plan":
		writeJSON(result)
	case "present", "cleanup":
		// 协议要求这两个 action 的 stdout 为空。
	default:
		if result != nil {
			writeJSON(result)
		}
	}
	return 0
}

func scriptTimeout() time.Duration {
	raw := strings.TrimSpace(os.Getenv("LACTSSL_LITE_LUA_TIMEOUT_MS"))
	if raw == "" {
		return DefaultTimeout
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value <= 0 {
		return DefaultTimeout
	}
	timeout := time.Duration(value) * time.Millisecond
	if timeout > 5*time.Minute {
		timeout = 5 * time.Minute
	}
	return timeout
}

func writeVerify(result any) {
	if object, ok := result.(map[string]any); ok {
		if _, exists := object["checks"]; exists {
			writeJSON(object)
			return
		}
	}
	writeJSON(map[string]any{"checks": result})
}

func writeOptions(result any) {
	if object, ok := result.(map[string]any); ok {
		if _, exists := object["options"]; exists {
			writeJSON(object)
			return
		}
	}
	writeJSON(map[string]any{"options": result})
}

func writeJSON(value any) {
	data, err := json.Marshal(value)
	if err != nil {
		fmt.Fprintf(os.Stderr, "编码插件结果失败: %v\n", err)
		return
	}
	_, _ = os.Stdout.Write(data)
	_, _ = os.Stdout.Write([]byte("\n"))
}
