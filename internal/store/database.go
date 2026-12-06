package store

import "fmt"

// DatabaseStats 描述 SQLite 当前页与空闲页分布，用于“数据优化”页面。
// FileSize/WALSize 等文件级指标由 API 层补充，这里只读取数据库内部页信息。
type DatabaseStats struct {
	PageSize      int64  `json:"page_size"`
	PageCount     int64  `json:"page_count"`
	FreelistCount int64  `json:"freelist_count"`
	LiveBytes     int64  `json:"live_bytes"`
	FreeBytes     int64  `json:"free_bytes"`
	AutoVacuum    int    `json:"auto_vacuum"`
	JournalMode   string `json:"journal_mode"`
}

// DatabaseStats 读取 SQLite 页统计。
func (s *Store) DatabaseStats() (*DatabaseStats, error) {
	stats := &DatabaseStats{}
	if err := s.DB.QueryRow(`PRAGMA page_size`).Scan(&stats.PageSize); err != nil {
		return nil, fmt.Errorf("读取数据库页大小失败: %w", err)
	}
	if err := s.DB.QueryRow(`PRAGMA page_count`).Scan(&stats.PageCount); err != nil {
		return nil, fmt.Errorf("读取数据库总页数失败: %w", err)
	}
	if err := s.DB.QueryRow(`PRAGMA freelist_count`).Scan(&stats.FreelistCount); err != nil {
		return nil, fmt.Errorf("读取数据库空闲页失败: %w", err)
	}
	if err := s.DB.QueryRow(`PRAGMA auto_vacuum`).Scan(&stats.AutoVacuum); err != nil {
		return nil, fmt.Errorf("读取数据库自动回收模式失败: %w", err)
	}
	if err := s.DB.QueryRow(`PRAGMA journal_mode`).Scan(&stats.JournalMode); err != nil {
		return nil, fmt.Errorf("读取数据库日志模式失败: %w", err)
	}
	// 极端情况下统计值可能短暂不一致，避免出现负的活跃字节数。
	if stats.FreelistCount > stats.PageCount {
		stats.FreelistCount = stats.PageCount
	}
	stats.LiveBytes = (stats.PageCount - stats.FreelistCount) * stats.PageSize
	stats.FreeBytes = stats.FreelistCount * stats.PageSize
	return stats, nil
}

// Vacuum 执行完整 VACUUM，回收已删除数据留下的空闲页并整理数据库文件。
// VACUUM 会占用当前唯一连接，调用方应串行化并提示用户避免同时操作。
func (s *Store) Vacuum() error {
	if _, err := s.DB.Exec(`VACUUM`); err != nil {
		return fmt.Errorf("执行 VACUUM 失败: %w", err)
	}
	// 空间回收后尽量把 WAL 截断；checkpoint 失败不影响 VACUUM 已成功的事实。
	var busy, logPages, checkpointed int
	_ = s.DB.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logPages, &checkpointed)
	// 让 SQLite 更新查询规划统计，避免清理后仍使用旧统计。
	_, _ = s.DB.Exec(`PRAGMA optimize`)
	return nil
}
