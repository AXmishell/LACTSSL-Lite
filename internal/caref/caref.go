// Package caref 提供公共 CA 官方公布的速率限制参考值。
//
// 这些数据仅用于界面展示参考，不参与任何限流、调度、失败切换、重试
// 或任务状态判断。管理端强制限流请使用 internal/ratelimit。
package caref

import (
	_ "embed"
	"fmt"

	"gopkg.in/yaml.v3"
)

//go:embed rate_limits.yaml
var rateLimitsYAML []byte

// Item 是单个维度的公共 CA 速率限制参考值。
type Item struct {
	Scope         string `json:"scope" yaml:"scope"`
	Metric        string `json:"metric" yaml:"metric"`
	Limit         int    `json:"limit" yaml:"limit"`
	WindowSeconds int    `json:"window_seconds" yaml:"window_seconds"`
	Burst         int    `json:"burst,omitempty" yaml:"burst"`
	Endpoint      string `json:"endpoint,omitempty" yaml:"endpoint"`
	NoteKey       string `json:"note_key,omitempty" yaml:"note_key"`
	Note          string `json:"note,omitempty" yaml:"note"`
}

// Profile 是单个公共 CA 的速率限制参考配置。
type Profile struct {
	Status        string `json:"status" yaml:"status"` // published | partial | unpublished
	SourceURL     string `json:"source_url,omitempty" yaml:"source_url"`
	SourceUpdated string `json:"source_updated,omitempty" yaml:"source_updated"`
	LastSynced    string `json:"last_synced,omitempty" yaml:"last_synced"`
	NoteKey       string `json:"note_key,omitempty" yaml:"note_key"`
	Note          string `json:"note,omitempty" yaml:"note"`
	Items         []Item `json:"items" yaml:"items"`
}

// document 是 rate_limits.yaml 的顶层结构。
type document struct {
	Version   int                `yaml:"version"`
	UpdatedAt string             `yaml:"updated_at"`
	Profiles  map[string]Profile `yaml:"profiles"`
}

var profiles map[string]Profile

func init() {
	var doc document
	if err := yaml.Unmarshal(rateLimitsYAML, &doc); err != nil {
		panic(fmt.Sprintf("caref: 解析 rate_limits.yaml 失败: %v", err))
	}
	profiles = doc.Profiles
	if profiles == nil {
		panic("caref: 解析 rate_limits.yaml 失败: 缺少 profiles 配置")
	}
}

// For 返回指定 CA 的速率限制参考配置深拷贝。
// 未知 CA 返回 status 为 unpublished、items 为空切片的配置。
func For(value string) Profile {
	if p, ok := profiles[value]; ok {
		return clone(p)
	}
	return Profile{Status: "unpublished", Items: []Item{}}
}

// Has 报告 rate_limits.yaml 中是否存在指定 CA 的参考配置。
func Has(value string) bool {
	_, ok := profiles[value]
	return ok
}

// All 返回全部 CA 的参考配置深拷贝。
func All() map[string]Profile {
	out := make(map[string]Profile, len(profiles))
	for value, profile := range profiles {
		out[value] = clone(profile)
	}
	return out
}

func clone(p Profile) Profile {
	out := p
	out.Items = make([]Item, len(p.Items))
	copy(out.Items, p.Items)
	return out
}
