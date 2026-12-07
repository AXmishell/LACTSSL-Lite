package common

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	pluginexec "lactssl/internal/plugin/internal/runtime/exec"
	contract "lactssl/internal/plugin/sdk/contract"
)

// PermissionStrings 把契约权限转换为环境变量使用的字符串列表。
func PermissionStrings(permissions []contract.Permission) []string {
	out := make([]string, 0, len(permissions))
	for _, permission := range permissions {
		if value := strings.TrimSpace(string(permission)); value != "" {
			out = append(out, value)
		}
	}
	return out
}

// Describe 是 v2 契约脚本 `__describe` 动作的返回结构。
type Describe struct {
	Manifest contract.Manifest `json:"manifest"`
	Methods  []string          `json:"methods"`
}

// DescribeContract 在沙箱中读取 v2 脚本的清单与已实现方法名。
// 调用方负责设置超时、内存与输出上限；该动作不会注册任何网络能力。
func DescribeContract(ctx context.Context, script string, opts pluginexec.Options) (Describe, error) {
	opts.Env = append(opts.Env, "LACTSSL_LITE_PLUGIN_CONTRACT="+contract.Schema)
	stdout, stderr, err := RunLua(ctx, script, "__describe", nil, opts)
	if err != nil {
		return Describe{}, fmt.Errorf("Lua 契约探测失败: %v%s", err, discoverSuffix(stderr))
	}
	var result Describe
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &result); err != nil {
		return Describe{}, fmt.Errorf("解析 Lua 契约描述失败: %v", err)
	}
	return result, nil
}

// discoverSuffix 把 stderr 截断后拼到错误信息中；stderr 为空时返回空串。
func discoverSuffix(stderr string) string {
	stderr = strings.TrimSpace(stderr)
	if stderr == "" {
		return ""
	}
	if len(stderr) > 512 {
		stderr = stderr[:512] + "..."
	}
	return ": " + stderr
}
