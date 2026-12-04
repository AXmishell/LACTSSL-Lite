package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"gopkg.in/yaml.v3"
)

// 本文件保留启动流程与配置文件回写共用的辅助函数：
// 可信代理规范化，以及就地修改 yaml.Node 所需的最小工具。

// NormalizeTrustedProxies 规范化可信代理列表：校验、去重、统一 IPv4/IPv6 写法。
func NormalizeTrustedProxies(values []string) ([]string, error) {
	out := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, item := range values {
		value, err := NormalizeTrustedProxy(item)
		if err != nil {
			return nil, err
		}
		if seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out, nil
}

// NormalizeTrustedProxy 校验并规范化单个可信代理 IP/CIDR。
// 单地址返回不带前缀的 IP，网段返回掩码后的 CIDR；拒绝 /0 与带 zone 的地址。
func NormalizeTrustedProxy(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", fmt.Errorf("server.trusted_proxies 不能包含空值")
	}
	if strings.Contains(value, "/") {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return "", fmt.Errorf("server.trusted_proxies 包含无效 CIDR: %s", value)
		}
		if prefix.Addr().Zone() != "" {
			return "", fmt.Errorf("server.trusted_proxies 不支持带网卡 zone 的地址: %s", value)
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return "", fmt.Errorf("server.trusted_proxies 的 IPv4-mapped 网段前缀过短: %s", value)
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		if prefix.Bits() == 0 {
			return "", fmt.Errorf("server.trusted_proxies 不允许使用 /0 网段: %s", value)
		}
		return prefix.Masked().String(), nil
	}
	addr, err := netip.ParseAddr(value)
	if err != nil {
		return "", fmt.Errorf("server.trusted_proxies 包含无效 IP: %s", value)
	}
	if addr.Zone() != "" {
		return "", fmt.Errorf("server.trusted_proxies 不支持带网卡 zone 的地址: %s", value)
	}
	return addr.Unmap().String(), nil
}

func documentMapping(doc *yaml.Node) (*yaml.Node, error) {
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil, errors.New("配置文件为空")
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, errors.New("配置文件根节点必须是映射")
	}
	return root, nil
}

func ensureMapping(parent *yaml.Node, key string) (*yaml.Node, error) {
	value, index := mappingValue(parent, key)
	if value == nil {
		node := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		parent.Content = append(parent.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
			node,
		)
		return node, nil
	}
	switch value.Kind {
	case yaml.MappingNode:
		return value, nil
	case yaml.ScalarNode:
		if value.Tag == "!!null" || value.Value == "" {
			replacement := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			parent.Content[index] = replacement
			return replacement, nil
		}
	}
	return nil, fmt.Errorf("%s 必须是映射", key)
}

func mappingValue(parent *yaml.Node, key string) (*yaml.Node, int) {
	for i := 0; i+1 < len(parent.Content); i += 2 {
		if parent.Content[i].Value == key {
			return parent.Content[i+1], i + 1
		}
	}
	return nil, -1
}

func setScalar(parent *yaml.Node, key, tag, value string) error {
	existing, index := mappingValue(parent, key)
	if existing != nil && existing.Kind != yaml.ScalarNode {
		return fmt.Errorf("%s 必须是标量", key)
	}
	node := &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value}
	if existing != nil {
		node.HeadComment = existing.HeadComment
		node.LineComment = existing.LineComment
		node.FootComment = existing.FootComment
		parent.Content[index] = node
		return nil
	}
	parent.Content = append(parent.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		node,
	)
	return nil
}
