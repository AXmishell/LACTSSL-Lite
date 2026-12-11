package config

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// SetListenPort 修改 config.yaml 中的监听端口。
// 如果 server.addr 已配置为 host:port，则同步替换其中的端口，避免只改
// server.port 但实际监听地址仍使用旧端口。
func SetListenPort(path string, port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("端口号必须在 1-65535 之间: %d", port)
	}
	doc, err := readConfigDocument(path)
	if err != nil {
		return err
	}
	root, err := documentMapping(doc)
	if err != nil {
		return err
	}
	server, err := ensureMapping(root, "server")
	if err != nil {
		return err
	}
	if err := setScalar(server, "port", "!!int", strconv.Itoa(port)); err != nil {
		return fmt.Errorf("修改 server.port 失败: %w", err)
	}
	if addrNode, _ := mappingValue(server, "addr"); addrNode != nil && addrNode.Kind == yaml.ScalarNode {
		addr := strings.TrimSpace(addrNode.Value)
		if addr != "" && addrNode.Tag != "!!null" {
			host, _, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				return fmt.Errorf("server.addr 格式不正确，应为 host:port: %s", addr)
			}
			if err := setScalar(server, "addr", "!!str", net.JoinHostPort(host, strconv.Itoa(port))); err != nil {
				return fmt.Errorf("修改 server.addr 失败: %w", err)
			}
		}
	}
	return writeConfigDocument(path, doc)
}

// ClearServerTLS 清空 config.yaml 中的 server.tls 证书与私钥。
// 用于 CLI 关闭 HTTPS；清空后仍需重启服务才能生效。
func ClearServerTLS(path string) error {
	doc, err := readConfigDocument(path)
	if err != nil {
		return err
	}
	root, err := documentMapping(doc)
	if err != nil {
		return err
	}
	server, err := ensureMapping(root, "server")
	if err != nil {
		return err
	}
	tls, err := ensureMapping(server, "tls")
	if err != nil {
		return err
	}
	if err := setScalar(tls, "cert", "!!str", ""); err != nil {
		return fmt.Errorf("清空 server.tls.cert 失败: %w", err)
	}
	if err := setScalar(tls, "key", "!!str", ""); err != nil {
		return fmt.Errorf("清空 server.tls.key 失败: %w", err)
	}
	return writeConfigDocument(path, doc)
}

// readConfigDocument 读取并解析配置文件，保留注释与未知字段。
func readConfigDocument(path string) (*yaml.Node, error) {
	if _, err := ensureConfigFile(path); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取配置文件 %s 失败: %w", path, err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("解析配置文件失败: %w", err)
	}
	if _, err := documentMapping(&doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

// writeConfigDocument 以两空格缩进回写 YAML，并保持文件权限为 0600。
func writeConfigDocument(path string, doc *yaml.Node) error {
	var buf bytes.Buffer
	encoder := yaml.NewEncoder(&buf)
	encoder.SetIndent(2)
	if err := encoder.Encode(doc); err != nil {
		return fmt.Errorf("生成配置文件失败: %w", err)
	}
	if err := encoder.Close(); err != nil {
		return fmt.Errorf("生成配置文件失败: %w", err)
	}
	return writeFile(path, buf.Bytes())
}
