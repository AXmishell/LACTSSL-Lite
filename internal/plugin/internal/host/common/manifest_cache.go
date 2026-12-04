package common

import "sync"

// ManifestCache 缓存按文件内容摘要索引的 manifest 探测结果。
//
// Lua 插件的 manifest 需要启动脚本进程执行，一次全量重扫几百个 Lua 脚本会
// 产生同样数量的进程启动开销。manifest 只由脚本内容决定，因此这里用 sha256
// 作为键：文件被修改或替换后摘要变化，自然不会命中旧结果；安装记录与摘要
// 校验仍在缓存命中前完成，安全性不受影响。
//
// 缓存只保存探测成功的 manifest，失败结果不入缓存，便于修复文件后立即重试。
type ManifestCache[M any] struct {
	mu      sync.Mutex
	max     int
	entries map[string]M
	order   []string
}

// NewManifestCache 创建最多保存 max 条结果的缓存；max <= 0 时使用默认值。
func NewManifestCache[M any](max int) *ManifestCache[M] {
	if max <= 0 {
		max = DefaultManifestCacheSize
	}
	return &ManifestCache[M]{
		max:     max,
		entries: make(map[string]M, max),
	}
}

// DefaultManifestCacheSize 足以容纳一次全量插件目录扫描，并留出升级版本的空间。
const DefaultManifestCacheSize = 1024

// Get 返回指定键的缓存结果。
func (c *ManifestCache[M]) Get(key string) (M, bool) {
	var zero M
	if c == nil {
		return zero, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	value, ok := c.entries[key]
	return value, ok
}

// Put 写入缓存；超出容量时按写入顺序淘汰最早的一条。
func (c *ManifestCache[M]) Put(key string, value M) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[key]; exists {
		c.entries[key] = value
		return
	}
	for len(c.order) >= c.max {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.entries, oldest)
	}
	c.order = append(c.order, key)
	c.entries[key] = value
}
