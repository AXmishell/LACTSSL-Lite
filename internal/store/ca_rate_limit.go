package store

import (
	"database/sql"

	"lactssl/internal/model"
)

// caRateLimitColumns 是 ca_rate_limits 的固定列顺序。
const caRateLimitColumns = `id,ca_value,scope,metric,endpoint,limit_value,window_seconds,burst,note,source,created_at,updated_at`

// caRateLimitObservationColumns 是 ca_rate_limit_observations 的固定列顺序。
const caRateLimitObservationColumns = `id,ca_value,scope,metric,endpoint,limit_value,window_seconds,burst,retry_after_seconds,detail,status,observed_at,created_at,updated_at`

// CARateLimitExists 判断相同 CA、作用域、指标、端点与窗口的记录是否已存在。
// excludeID 非 0 时忽略该行，供编辑场景使用。
func (s *Store) CARateLimitExists(caValue, scope, metric, endpoint string, windowSeconds int, excludeID int64) (bool, error) {
	query := `SELECT COUNT(*) FROM ca_rate_limits
		WHERE ca_value=? AND scope=? AND metric=? AND endpoint=? AND window_seconds=?`
	args := []any{caValue, scope, metric, endpoint, windowSeconds}
	if excludeID > 0 {
		query += ` AND id<>?`
		args = append(args, excludeID)
	}
	var count int
	if err := s.DB.QueryRow(query, args...).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

// CreateCARateLimit 新增一条实际限速记录。
func (s *Store) CreateCARateLimit(item *model.CARateLimit) error {
	now := nowUTC()
	if item.Source == "" {
		item.Source = model.CARateLimitSourceManual
	}
	id, err := s.DB.InsertID(`INSERT INTO ca_rate_limits(
		ca_value,scope,metric,endpoint,limit_value,window_seconds,burst,note,source,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		item.CAValue, item.Scope, item.Metric, item.Endpoint, item.Limit,
		item.WindowSeconds, item.Burst, item.Note, item.Source, now, now)
	if err != nil {
		return err
	}
	item.ID = id
	item.CreatedAt, item.UpdatedAt = now, now
	return nil
}

// UpdateCARateLimit 更新一条实际限速记录。
func (s *Store) UpdateCARateLimit(item *model.CARateLimit) error {
	now := nowUTC()
	if item.Source == "" {
		item.Source = model.CARateLimitSourceManual
	}
	res, err := s.DB.Exec(`UPDATE ca_rate_limits SET
		ca_value=?,scope=?,metric=?,endpoint=?,limit_value=?,window_seconds=?,burst=?,note=?,source=?,updated_at=?
		WHERE id=?`,
		item.CAValue, item.Scope, item.Metric, item.Endpoint, item.Limit,
		item.WindowSeconds, item.Burst, item.Note, item.Source, now, item.ID)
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
	item.UpdatedAt = now
	return nil
}

// GetCARateLimit 按 ID 查询一条实际限速记录。
func (s *Store) GetCARateLimit(id int64) (*model.CARateLimit, error) {
	row := s.DB.QueryRow(`SELECT `+caRateLimitColumns+` FROM ca_rate_limits WHERE id=?`, id)
	item, err := scanCARateLimit(row)
	if err != nil {
		return nil, err
	}
	return item, nil
}

// GetCARateLimitByKey 按唯一维度查询实际限速记录。
func (s *Store) GetCARateLimitByKey(caValue, scope, metric, endpoint string, windowSeconds int) (*model.CARateLimit, error) {
	row := s.DB.QueryRow(`SELECT `+caRateLimitColumns+` FROM ca_rate_limits
		WHERE ca_value=? AND scope=? AND metric=? AND endpoint=? AND window_seconds=?`,
		caValue, scope, metric, endpoint, windowSeconds)
	item, err := scanCARateLimit(row)
	if err != nil {
		return nil, err
	}
	return item, nil
}

// ListCARateLimits 返回全部实际限速记录，按 CA 与 ID 排序。
func (s *Store) ListCARateLimits() ([]model.CARateLimit, error) {
	rows, err := s.DB.Query(`SELECT ` + caRateLimitColumns + ` FROM ca_rate_limits ORDER BY ca_value, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]model.CARateLimit, 0)
	for rows.Next() {
		item, err := scanCARateLimit(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return list, nil
}

// DeleteCARateLimit 删除一条实际限速记录。
func (s *Store) DeleteCARateLimit(id int64) error {
	res, err := s.DB.Exec(`DELETE FROM ca_rate_limits WHERE id=?`, id)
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

// DeleteCARateLimitsByCA 删除某个 CA 的全部实际限速与观测记录，供删除通用 ACME 上游时清理。
func (s *Store) DeleteCARateLimitsByCA(caValue string) error {
	if _, err := s.DB.Exec(`DELETE FROM ca_rate_limits WHERE ca_value=?`, caValue); err != nil {
		return err
	}
	_, err := s.DB.Exec(`DELETE FROM ca_rate_limit_observations WHERE ca_value=?`, caValue)
	return err
}

// UpsertCARateLimitObservation 写入或刷新一条 429 观测建议。
// 已采纳或已忽略的同维度记录只更新时间与详情，不重新回到待处理状态。
func (s *Store) UpsertCARateLimitObservation(item *model.CARateLimitObservation) error {
	now := nowUTC()
	if item.ObservedAt.IsZero() {
		item.ObservedAt = now
	}
	_, err := s.DB.Exec(`INSERT INTO ca_rate_limit_observations(
		ca_value,scope,metric,endpoint,limit_value,window_seconds,burst,retry_after_seconds,detail,status,observed_at,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,'pending',?,?,?)
		ON CONFLICT(ca_value,scope,metric,endpoint,window_seconds) DO UPDATE SET
			limit_value=excluded.limit_value,
			burst=excluded.burst,
			retry_after_seconds=excluded.retry_after_seconds,
			detail=excluded.detail,
			observed_at=excluded.observed_at,
			updated_at=excluded.updated_at`,
		item.CAValue, item.Scope, item.Metric, item.Endpoint, item.Limit,
		item.WindowSeconds, item.Burst, item.RetryAfterSeconds, item.Detail,
		item.ObservedAt, now, now)
	if err != nil {
		return err
	}
	return nil
}

// GetCARateLimitObservation 按 ID 查询一条观测建议。
func (s *Store) GetCARateLimitObservation(id int64) (*model.CARateLimitObservation, error) {
	row := s.DB.QueryRow(`SELECT `+caRateLimitObservationColumns+` FROM ca_rate_limit_observations WHERE id=?`, id)
	item, err := scanCARateLimitObservation(row)
	if err != nil {
		return nil, err
	}
	return item, nil
}

// ListPendingCARateLimitObservations 返回待处理的观测建议。
func (s *Store) ListPendingCARateLimitObservations() ([]model.CARateLimitObservation, error) {
	rows, err := s.DB.Query(`SELECT ` + caRateLimitObservationColumns + ` FROM ca_rate_limit_observations
		WHERE status='pending' ORDER BY observed_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]model.CARateLimitObservation, 0)
	for rows.Next() {
		item, err := scanCARateLimitObservation(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return list, nil
}

// SetCARateLimitObservationStatus 更新观测建议状态。
func (s *Store) SetCARateLimitObservationStatus(id int64, status string) error {
	res, err := s.DB.Exec(`UPDATE ca_rate_limit_observations SET status=?,updated_at=? WHERE id=?`,
		status, nowUTC(), id)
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

// scanCARateLimit 从固定列顺序扫描一条记录。
func scanCARateLimit(row interface{ Scan(...any) error }) (*model.CARateLimit, error) {
	var item model.CARateLimit
	if err := row.Scan(
		&item.ID, &item.CAValue, &item.Scope, &item.Metric, &item.Endpoint,
		&item.Limit, &item.WindowSeconds, &item.Burst, &item.Note, &item.Source,
		&item.CreatedAt, &item.UpdatedAt,
	); err != nil {
		return nil, err
	}
	return &item, nil
}

// scanCARateLimitObservation 从固定列顺序扫描一条观测建议。
func scanCARateLimitObservation(row interface{ Scan(...any) error }) (*model.CARateLimitObservation, error) {
	var item model.CARateLimitObservation
	if err := row.Scan(
		&item.ID, &item.CAValue, &item.Scope, &item.Metric, &item.Endpoint,
		&item.Limit, &item.WindowSeconds, &item.Burst, &item.RetryAfterSeconds,
		&item.Detail, &item.Status, &item.ObservedAt, &item.CreatedAt, &item.UpdatedAt,
	); err != nil {
		return nil, err
	}
	return &item, nil
}
