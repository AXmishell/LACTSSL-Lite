package store

import (
	"database/sql"
	"errors"
	"strings"
	"time"

	"lactssl/internal/model"
)

const dnsCleanupRecordColumns = `id,task_id,zotrus_order_id,dns_account_id,domain,name,record_type,value,
	zone,relative_name,ttl,token,key_auth,reason,state,attempts,last_error,next_attempt_at,created_at,updated_at`

// normalizeDNSCleanupName 统一 DNS 记录名：小写、去掉尾部点。
func normalizeDNSCleanupName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// normalizeDNSCleanupRecordType 统一记录类型为大写。
func normalizeDNSCleanupRecordType(recordType string) string {
	return strings.ToUpper(strings.TrimSpace(recordType))
}

// normalizeDNSCleanupValue 去掉记录值两侧空白。
func normalizeDNSCleanupValue(value string) string {
	return strings.TrimSpace(value)
}

// normalizeDNSCleanupLimit 为后台扫描提供稳定的默认批量大小。
func normalizeDNSCleanupLimit(limit int) int {
	if limit <= 0 {
		return 100
	}
	return limit
}

// UpsertDNSCleanupRecord 写入一条活动记录；键已存在时重置重试状态。
// 键为 (task_id, zotrus_order_id, name, record_type, value)，并回填 rec.ID 与时间戳。
func (s *Store) UpsertDNSCleanupRecord(rec *model.DNSCleanupRecord) error {
	if rec == nil {
		return errors.New("dns cleanup record is nil")
	}
	name := normalizeDNSCleanupName(rec.Name)
	recordType := normalizeDNSCleanupRecordType(rec.RecordType)
	value := normalizeDNSCleanupValue(rec.Value)
	now := nowUTC()
	id, err := s.DB.InsertID(`INSERT OR REPLACE INTO dns_cleanup_records(
		task_id,zotrus_order_id,dns_account_id,domain,name,record_type,value,zone,relative_name,
		ttl,token,key_auth,reason,state,attempts,last_error,next_attempt_at,created_at,updated_at
	) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,'',NULL,?,?)`,
		rec.TaskID, rec.ZotrusOrderID, rec.DNSAccountID, rec.Domain, name, recordType, value,
		rec.Zone, rec.RelativeName, rec.TTL, rec.Token, rec.KeyAuth, rec.Reason,
		model.DNSCleanupStateActive, now, now,
	)
	if err != nil {
		return err
	}
	rec.ID = id
	rec.Name = name
	rec.RecordType = recordType
	rec.Value = value
	rec.State = model.DNSCleanupStateActive
	rec.Attempts = 0
	rec.LastError = ""
	rec.NextAttemptAt = nil
	rec.CreatedAt = now
	rec.UpdatedAt = now
	return nil
}

// DeleteDNSCleanupRecord 按规范化后的复合键删除记录，用于清理成功后收尾。
func (s *Store) DeleteDNSCleanupRecord(taskID, zotrusOrderID int64, name, recordType, value string) error {
	_, err := s.DB.Exec(`DELETE FROM dns_cleanup_records
		WHERE task_id=? AND zotrus_order_id=? AND name=? AND record_type=? AND value=?`,
		taskID, zotrusOrderID, normalizeDNSCleanupName(name),
		normalizeDNSCleanupRecordType(recordType), normalizeDNSCleanupValue(value))
	return err
}

// DeleteDNSCleanupRecordByID 按主键删除记录。
func (s *Store) DeleteDNSCleanupRecordByID(id int64) error {
	_, err := s.DB.Exec(`DELETE FROM dns_cleanup_records WHERE id=?`, id)
	return err
}

// GetDNSCleanupRecordByID 按主键返回清理记录；不存在时返回 sql.ErrNoRows。
func (s *Store) GetDNSCleanupRecordByID(id int64) (*model.DNSCleanupRecord, error) {
	return scanDNSCleanupRecord(s.DB.QueryRow(`SELECT `+dnsCleanupRecordColumns+`
		FROM dns_cleanup_records WHERE id=?`, id))
}

// ListDNSCleanupRecordsByTask 返回任务下的全部清理记录。
func (s *Store) ListDNSCleanupRecordsByTask(taskID int64) ([]model.DNSCleanupRecord, error) {
	return queryRows(s.DB, `SELECT `+dnsCleanupRecordColumns+` FROM dns_cleanup_records
		WHERE task_id=? ORDER BY id`, scanDNSCleanupRecord, taskID)
}

// ListDNSCleanupRecordsByOrder 返回零信订单下的全部清理记录。
func (s *Store) ListDNSCleanupRecordsByOrder(orderID int64) ([]model.DNSCleanupRecord, error) {
	return queryRows(s.DB, `SELECT `+dnsCleanupRecordColumns+` FROM dns_cleanup_records
		WHERE zotrus_order_id=? ORDER BY id`, scanDNSCleanupRecord, orderID)
}

// ListPendingDNSCleanupRecords 返回到达重试时间的待删除记录。
// next_attempt_at 为空表示立即可处理。
func (s *Store) ListPendingDNSCleanupRecords(now time.Time, limit int) ([]model.DNSCleanupRecord, error) {
	return queryRows(s.DB, `SELECT `+dnsCleanupRecordColumns+` FROM dns_cleanup_records
		WHERE state=? AND (next_attempt_at IS NULL OR next_attempt_at<=?)
		ORDER BY id LIMIT ?`, scanDNSCleanupRecord,
		model.DNSCleanupStatePending, now, normalizeDNSCleanupLimit(limit))
}

// ListActiveDNSCleanupRecords 返回长期未更新的活动记录，供启动时的孤儿对账。
func (s *Store) ListActiveDNSCleanupRecords(before time.Time, limit int) ([]model.DNSCleanupRecord, error) {
	return queryRows(s.DB, `SELECT `+dnsCleanupRecordColumns+` FROM dns_cleanup_records
		WHERE state=? AND updated_at<=? ORDER BY id LIMIT ?`, scanDNSCleanupRecord,
		model.DNSCleanupStateActive, before, normalizeDNSCleanupLimit(limit))
}

// MarkDNSCleanupRecordPending 把记录标记为待删除，并累加重试次数。
// next 为零值时写入 NULL，表示下一轮立即处理。
func (s *Store) MarkDNSCleanupRecordPending(id int64, lastError string, next time.Time) error {
	res, err := s.DB.Exec(`UPDATE dns_cleanup_records
		SET state=?,attempts=attempts+1,last_error=?,next_attempt_at=?,updated_at=?
		WHERE id=?`,
		model.DNSCleanupStatePending, lastError, nullableTime(&next), nowUTC(), id)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// QueueDNSCleanupRecord 把记录转为待清理但不累加重试次数。
// 用于“明确需要清理”的状态转换（重置订单、删除任务、孤儿对账），
// 与真正的清理失败重试区分开。
func (s *Store) QueueDNSCleanupRecord(id int64, next time.Time) error {
	res, err := s.DB.Exec(`UPDATE dns_cleanup_records
		SET state=?,next_attempt_at=?,updated_at=? WHERE id=?`,
		model.DNSCleanupStatePending, nullableTime(&next), nowUTC(), id)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// MarkDNSCleanupRecordPendingByKey 按规范化复合键标记待删除，
// 用于 CleanUpRecord 失败时尚未拿到主键的场景。
func (s *Store) MarkDNSCleanupRecordPendingByKey(taskID, zotrusOrderID int64, name, recordType, value, lastError string, next time.Time) error {
	res, err := s.DB.Exec(`UPDATE dns_cleanup_records
		SET state=?,attempts=attempts+1,last_error=?,next_attempt_at=?,updated_at=?
		WHERE task_id=? AND zotrus_order_id=? AND name=? AND record_type=? AND value=?`,
		model.DNSCleanupStatePending, lastError, nullableTime(&next), nowUTC(),
		taskID, zotrusOrderID, normalizeDNSCleanupName(name),
		normalizeDNSCleanupRecordType(recordType), normalizeDNSCleanupValue(value))
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func scanDNSCleanupRecord(row interface{ Scan(...any) error }) (*model.DNSCleanupRecord, error) {
	var (
		rec  model.DNSCleanupRecord
		next sql.NullTime
	)
	if err := row.Scan(
		&rec.ID, &rec.TaskID, &rec.ZotrusOrderID, &rec.DNSAccountID, &rec.Domain, &rec.Name,
		&rec.RecordType, &rec.Value, &rec.Zone, &rec.RelativeName, &rec.TTL, &rec.Token,
		&rec.KeyAuth, &rec.Reason, &rec.State, &rec.Attempts, &rec.LastError, &next,
		&rec.CreatedAt, &rec.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if next.Valid {
		value := next.Time
		rec.NextAttemptAt = &value
	}
	return &rec, nil
}
