// contractcheck 校验 v2 契约脚本的清单、能力协商与已实现方法是否一致。
//
// 用法:
//
//	go run ./plugins/tools/plugin/contractcheck -kind dns [-dir path] [files...]
//
// 脚本通过沙箱执行 `__describe` 动作，因此无需启动宿主即可在 CI 中检查
// 插件清单与 Lua 实现是否同步。
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	pluginapi "lactssl/internal/plugin"
	"lactssl/pluginsdk/contract"
)

func main() {
	// 让 contractcheck 自身也能作为 Lua runner 的隐藏子命令执行，
	// 这样在开发机或 CI 上不依赖预先构建的主程序二进制。
	if len(os.Args) > 1 && os.Args[1] == "__lua_run" {
		os.Exit(pluginapi.RunLuaMain(os.Args[2:]))
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("contractcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	kindFlag := fs.String("kind", "", "插件类别: dns|deploy|notify（必填）")
	dirFlag := fs.String("dir", "", "扫描该目录；默认 plugins/main/plugins/<kind>")
	timeoutFlag := fs.Duration("timeout", 10*time.Second, "单个脚本的探测超时")
	requireV2 := fs.Bool("require-v2", false, "把非 v2 清单视为错误；默认跳过 v1 脚本")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	kind := contract.Kind(strings.TrimSpace(*kindFlag))
	if !kind.Valid() {
		fmt.Fprintln(stderr, "contractcheck: -kind 必须是 dns、deploy 或 notify")
		printUsage(stderr)
		return 2
	}

	dir := strings.TrimSpace(*dirFlag)
	if dir == "" {
		dir = filepath.Join("plugins", "main", "plugins", string(kind))
	}
	files, err := collectFiles(dir, fs.Args())
	if err != nil {
		fmt.Fprintf(stderr, "contractcheck: %v\n", err)
		return 2
	}
	if len(files) == 0 {
		printUsage(stderr)
		return 2
	}

	ctx := context.Background()
	failed := false
	for _, path := range files {
		describe, err := pluginapi.DescribeContractScript(ctx, path, *timeoutFlag)
		if err != nil {
			fmt.Fprintf(stdout, "%s: %v\n", path, err)
			failed = true
			continue
		}
		if !contract.IsV2(describe.Manifest.Schema) {
			if *requireV2 {
				fmt.Fprintf(stdout, "%s: 非 v2 清单（schema=%q）\n", path, describe.Manifest.Schema)
				failed = true
			} else {
				fmt.Fprintf(stdout, "%s: skip (v1 manifest)\n", path)
			}
			continue
		}
		if err := validateDescribe(kind, describe); err != nil {
			fmt.Fprintf(stdout, "%s: %v\n", path, err)
			failed = true
			continue
		}
		fmt.Fprintf(stdout, "%s: ok id=%s interfaces=%d\n", path, describe.Manifest.ID, len(describe.Manifest.Interfaces))
	}
	if failed {
		return 1
	}
	return 0
}

// validateDescribe 校验清单、宿主协商与脚本已实现方法。
func validateDescribe(kind contract.Kind, describe pluginapi.ContractDescribe) error {
	if err := describe.Manifest.ValidateForKind(kind); err != nil {
		return err
	}
	if err := describe.Manifest.Negotiate(contract.DefaultHostSupport()); err != nil {
		return err
	}
	if missing := missingMethods(describe.Manifest, describe.Methods); len(missing) > 0 {
		return fmt.Errorf("缺少已实现方法: %s", strings.Join(missing, ", "))
	}
	return nil
}

// missingMethods 返回清单声明但脚本未实现的方法，格式为 interface.method。
func missingMethods(manifest contract.Manifest, implemented []string) []string {
	have := make(map[string]bool, len(implemented))
	for _, name := range implemented {
		if name = strings.TrimSpace(name); name != "" {
			have[name] = true
		}
	}
	var missing []string
	for _, ref := range manifest.Interfaces {
		for _, method := range manifest.Methods(ref.Name) {
			method = strings.TrimSpace(method)
			if method == "" || have[method] {
				continue
			}
			missing = append(missing, ref.Name+"."+method)
		}
	}
	return missing
}

// collectFiles 收集目录下的 .lua 文件与命令行显式传入的脚本，去重后排序。
// 目录扫描支持新的插件布局：根目录下直接存放 .lua（兼容旧脚本），或每个
// 插件一个子目录、目录内存放 <id>.lua（再深一层不扫描）。显式参数可以是
// 脚本文件，也可以是插件目录。
func collectFiles(dir string, explicit []string) ([]string, error) {
	seen := map[string]bool{}
	var files []string
	add := func(path string) {
		cleaned := filepath.Clean(path)
		if seen[cleaned] {
			return
		}
		seen[cleaned] = true
		files = append(files, cleaned)
	}

	scan := func(root string) error {
		entries, err := os.ReadDir(root)
		if err != nil {
			return fmt.Errorf("扫描目录 %s 失败: %w", root, err)
		}
		for _, entry := range entries {
			path := filepath.Join(root, entry.Name())
			if entry.IsDir() {
				children, err := os.ReadDir(path)
				if err != nil {
					return fmt.Errorf("扫描目录 %s 失败: %w", path, err)
				}
				for _, child := range children {
					if child.IsDir() || !strings.EqualFold(filepath.Ext(child.Name()), ".lua") {
						continue
					}
					add(filepath.Join(path, child.Name()))
				}
				continue
			}
			if strings.EqualFold(filepath.Ext(entry.Name()), ".lua") {
				add(path)
			}
		}
		return nil
	}

	if strings.TrimSpace(dir) != "" {
		if err := scan(dir); err != nil {
			return nil, err
		}
	}
	for _, path := range explicit {
		info, err := os.Stat(path)
		if err == nil && info.IsDir() {
			if err := scan(path); err != nil {
				return nil, err
			}
			continue
		}
		add(path)
	}
	sort.Strings(files)
	return files, nil
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "用法: go run ./plugins/tools/plugin/contractcheck -kind dns|deploy|notify [-dir path] [-timeout 10s] [-require-v2] [files|plugin-dirs...]")
}
