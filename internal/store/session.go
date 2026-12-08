package store

import (
	"database/sql"
	"time"

	"lactssl/internal/model"
)

// insertSessionSQL 是会话登记语句。ON CONFLICT DO NOTHING 便于旧版令牌
// 在首次访问时自动补登记，同时不覆盖已存在的会话状态。
const insertSessionSQL = `INSERT INTO sessions(id,user_id,ip,login_ip,user_agent,strong_auth,created_at,last_seen_at,expires_at)
	VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`

// sessionLoginIP 返回用于写入 login_ip 的值；旧调用方没有显式设置时回退到当前 IP。
func sessionLoginIP(session *model.Session) string {
	if session.LoginIP != "" {
		return session.LoginIP
	}
	return session.IP
}

// CreateSession 写入一条登录会话。已存在同 ID 记录时保持原值，
// 便于旧版令牌在首次访问时自动补登记。
func (s *Store) CreateSession(session *model.Session) error {
	_, err := s.DB.Exec(insertSessionSQL,
		session.ID, session.UserID, session.IP, sessionLoginIP(session), session.UserAgent, boolInt(session.StrongAuth),
		session.CreatedAt, session.LastSeenAt, session.ExpiresAt)
	return err
}

// CreateSessionExclusive 在事务内登记新会话，并撤销该账户其他有效会话。
// 返回被替换的会话数量；同一事务保证不会出现「旧会话已撤销但新会话写入失败」。
func (s *Store) CreateSessionExclusive(session *model.Session) (int64, error) {
	tx, err := s.DB.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(insertSessionSQL,
		session.ID, session.UserID, session.IP, sessionLoginIP(session), session.UserAgent, boolInt(session.StrongAuth),
		session.CreatedAt, session.LastSeenAt, session.ExpiresAt); err != nil {
		return 0, err
	}
	now := nowUTC()
	res, err := tx.Exec(`UPDATE sessions SET revoked_at=?, revoked_reason='replaced'
		WHERE user_id=? AND id<>? AND revoked_at IS NULL AND expires_at > ?`,
		now, session.UserID, session.ID, now)
	if err != nil {
		return 0, err
	}
	revoked, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return revoked, nil
}

// GetSession 按会话 ID 查询记录。
func (s *Store) GetSession(id string) (*model.Session, error) {
	var (
		session     model.Session
		revoked     sql.NullTime
		reauthUntil sql.NullTime
		ipSwitched  sql.NullTime
		strongAuth  int
	)
	err := s.DB.QueryRow(`SELECT id,user_id,ip,login_ip,previous_ip,ip_switched_at,revoked_reason,user_agent,strong_auth,reauth_until,created_at,last_seen_at,expires_at,revoked_at
		FROM sessions WHERE id=?`, id).
		Scan(&session.ID, &session.UserID, &session.IP, &session.LoginIP, &session.PreviousIP, &ipSwitched,
			&session.RevokedReason, &session.UserAgent, &strongAuth, &reauthUntil,
			&session.CreatedAt, &session.LastSeenAt, &session.ExpiresAt, &revoked)
	if err != nil {
		return nil, err
	}
	session.StrongAuth = strongAuth == 1
	if reauthUntil.Valid {
		at := reauthUntil.Time
		session.ReauthUntil = &at
	}
	if ipSwitched.Valid {
		at := ipSwitched.Time
		session.IPSwitchedAt = &at
	}
	if revoked.Valid {
		at := revoked.Time
		session.RevokedAt = &at
	}
	return &session, nil
}

// ListSessions 返回账户下所有未撤销且未过期的会话。
func (s *Store) ListSessions(userID int64, now time.Time) ([]model.Session, error) {
	rows, err := s.DB.Query(`SELECT id,user_id,ip,login_ip,previous_ip,ip_switched_at,revoked_reason,user_agent,strong_auth,reauth_until,created_at,last_seen_at,expires_at
		FROM sessions WHERE user_id=? AND revoked_at IS NULL AND expires_at > ?
		ORDER BY last_seen_at DESC`, userID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	sessions := make([]model.Session, 0)
	for rows.Next() {
		var (
			session     model.Session
			reauthUntil sql.NullTime
			ipSwitched  sql.NullTime
			strongAuth  int
		)
		if err := rows.Scan(&session.ID, &session.UserID, &session.IP, &session.LoginIP, &session.PreviousIP, &ipSwitched,
			&session.RevokedReason, &session.UserAgent, &strongAuth, &reauthUntil,
			&session.CreatedAt, &session.LastSeenAt, &session.ExpiresAt); err != nil {
			return nil, err
		}
		session.StrongAuth = strongAuth == 1
		if reauthUntil.Valid {
			at := reauthUntil.Time
			session.ReauthUntil = &at
		}
		if ipSwitched.Valid {
			at := ipSwitched.Time
			session.IPSwitchedAt = &at
		}
		sessions = append(sessions, session)
	}
	return sessions, rows.Err()
}

// TouchSession 更新会话最近活跃时间；cutoff 用于限制写入频率。
func (s *Store) TouchSession(id string, now, cutoff time.Time) error {
	_, err := s.DB.Exec(`UPDATE sessions SET last_seen_at=? WHERE id=? AND last_seen_at < ?`, now, id, cutoff)
	return err
}

// SetSessionReauthUntil 记录本次会话的再认证有效期。
// 有效期只作用于单个会话，不影响其他设备或 API 密钥。
func (s *Store) SetSessionReauthUntil(id string, until time.Time) error {
	_, err := s.DB.Exec(`UPDATE sessions SET reauth_until=? WHERE id=? AND revoked_at IS NULL`,
		until.UTC(), id)
	return err
}

// RevokeSession 撤销指定会话并记录原因，返回是否命中记录。
func (s *Store) RevokeSession(userID int64, id, reason string) (bool, error) {
	res, err := s.DB.Exec(`UPDATE sessions SET revoked_at=?, revoked_reason=? WHERE id=? AND user_id=? AND revoked_at IS NULL`,
		nowUTC(), reason, id, userID)
	if err != nil {
		return false, err
	}
	affected, _ := res.RowsAffected()
	return affected > 0, nil
}

// RevokeOtherSessions 撤销除当前会话外的所有会话，返回撤销数量。
func (s *Store) RevokeOtherSessions(userID int64, keepID, reason string) (int64, error) {
	now := nowUTC()
	res, err := s.DB.Exec(`UPDATE sessions SET revoked_at=?, revoked_reason=?
		WHERE user_id=? AND id<>? AND revoked_at IS NULL AND expires_at > ?`,
		now, reason, userID, keepID, now)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SwitchSessionIP 在 guarded 策略下切换会话当前 IP，并保留旧 IP 作为并发检测基准。
// 只有当前 IP 仍等于 from 且会话未撤销时才生效，避免并发请求互相覆盖。
func (s *Store) SwitchSessionIP(id, from, to string, now time.Time) (bool, error) {
	res, err := s.DB.Exec(`UPDATE sessions SET previous_ip=ip, ip=?, ip_switched_at=?, last_seen_at=?
		WHERE id=? AND revoked_at IS NULL AND ip=?`, to, now, now, id, from)
	if err != nil {
		return false, err
	}
	affected, _ := res.RowsAffected()
	return affected > 0, nil
}

// RebindSessionIP 让会话重新绑定当前 IP，并清理切换历史。
// 用于旧会话升级兼容，以及在开启 strict/guarded 策略时重置当前会话基准。
func (s *Store) RebindSessionIP(id, ip string, now time.Time) error {
	_, err := s.DB.Exec(`UPDATE sessions SET ip=?, login_ip=?, previous_ip='', ip_switched_at=NULL, last_seen_at=?
		WHERE id=? AND revoked_at IS NULL`, ip, ip, now, id)
	return err
}

// DeleteUserSessions 删除账户的全部会话记录。
// 用于改密、换邮箱等会提升 TokenVersion 的操作。
func (s *Store) DeleteUserSessions(userID int64) error {
	_, err := s.DB.Exec(`DELETE FROM sessions WHERE user_id=?`, userID)
	return err
}

// DeleteAllSessions 删除全部服务端会话记录。
// 在 security.session_persistence: false 时由启动流程调用，与启动级 JWT
// 签名密钥配合，确保重启后旧登录不可恢复；默认开启会话保持时不调用。
func (s *Store) DeleteAllSessions() error {
	_, err := s.DB.Exec(`DELETE FROM sessions`)
	return err
}
