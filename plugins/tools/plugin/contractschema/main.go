// contractschema 生成插件清单 v2 的 JSON Schema 文件。
//
// 用法:
//
//	go run ./plugins/tools/plugin/contractschema [-out plugins/sdk/contract/schema.json]
//
// -out 为 - 时写到标准输出。
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"lactssl/pluginsdk/contract"
)

func main() {
	out := flag.String("out", "plugins/sdk/contract/schema.json", "输出路径，- 表示写到标准输出")
	flag.Parse()
	if err := run(*out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(out string) error {
	data, err := contract.SchemaJSON()
	if err != nil {
		return fmt.Errorf("生成契约 schema 失败: %w", err)
	}
	data = append(data, '\n')

	if out == "-" {
		_, err := os.Stdout.Write(data)
		return err
	}

	if dir := filepath.Dir(out); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("创建输出目录 %s 失败: %w", dir, err)
		}
	}
	if err := os.WriteFile(out, data, 0o644); err != nil {
		return fmt.Errorf("写入 %s 失败: %w", out, err)
	}
	return nil
}
