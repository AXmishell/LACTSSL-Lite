package config

import (
	"errors"
	"fmt"

	"gopkg.in/yaml.v3"
)

// 本文件保留启动流程与配置文件回写共用的辅助函数：
// 就地修改 yaml.Node 所需的最小工具。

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
