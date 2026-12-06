package api

import (
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"lactssl/internal/backup"
	"lactssl/internal/ratelimit"
	"lactssl/internal/service"
)

// databaseStats 返回 SQLite 页统计与数据库文件大小，供“数据优化”页面展示。
func (s *Server) databaseStats(c *gin.Context) {
	stats, err := s.Store.DatabaseStats()
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	fileSize, walSize, shmSize := s.databaseFileSizes()
	ok(c, gin.H{
		"file_size":          fileSize,
		"wal_size":           walSize,
		"shm_size":           shmSize,
		"page_size":          stats.PageSize,
		"page_count":         stats.PageCount,
		"freelist_count":     stats.FreelistCount,
		"live_bytes":         stats.LiveBytes,
		"free_bytes":         stats.FreeBytes,
		"auto_vacuum":        stats.AutoVacuum,
		"journal_mode":       stats.JournalMode,
		"backup_limit_bytes": backup.MaxUploadSize,
	})
}

// vacuumDatabase 执行完整 VACUUM。该操作会重建数据库文件并短暂占用唯一连接，
// 因此用互斥锁串行化，并提示调用方在低峰期执行。
func (s *Server) vacuumDatabase(c *gin.Context) {
	user := getUser(c)
	if user == nil {
		failKey(c, http.StatusUnauthorized, "api.error.unauthorized")
		return
	}
	if allowed, wait := s.allow(ratelimit.DatabaseVacuum, "database:vacuum:"+strconv.FormatInt(user.ID, 10)); !allowed {
		rateLimited(c, wait)
		return
	}
	if !s.databaseVacuumMu.TryLock() {
		failKey(c, http.StatusConflict, "api.error.database_vacuum_running")
		return
	}
	defer s.databaseVacuumMu.Unlock()

	before, _, _ := s.databaseFileSizes()
	startedAt := time.Now()
	if err := s.Store.Vacuum(); err != nil {
		s.logger().Warn("数据库空间回收失败",
			"error", service.SanitizeErrorText(err.Error()),
			"request_id", c.GetString(requestIDKey),
		)
		failKey(c, http.StatusInternalServerError, "api.error.database_vacuum_failed",
			"error", service.SanitizeErrorText(err.Error()))
		return
	}
	after, walSize, shmSize := s.databaseFileSizes()
	freed := before - after
	if freed < 0 {
		freed = 0
	}
	s.Store.AddLogKey("settings", 0, "info", "log.settings.database_vacuum", nil)

	payload := gin.H{
		"before_bytes": before,
		"after_bytes":  after,
		"freed_bytes":  freed,
		"wal_size":     walSize,
		"shm_size":     shmSize,
		"duration_ms":  time.Since(startedAt).Milliseconds(),
	}
	if stats, err := s.Store.DatabaseStats(); err == nil {
		payload["stats"] = stats
	}
	ok(c, payload)
}

// databaseFileSizes 返回主库、WAL 与 SHM 文件大小。文件不存在时按 0 处理。
func (s *Server) databaseFileSizes() (mainSize, walSize, shmSize int64) {
	if s.Backup == nil || s.Backup.DBPath == "" {
		return 0, 0, 0
	}
	size := func(path string) int64 {
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			return 0
		}
		return info.Size()
	}
	return size(s.Backup.DBPath), size(s.Backup.DBPath + "-wal"), size(s.Backup.DBPath + "-shm")
}
