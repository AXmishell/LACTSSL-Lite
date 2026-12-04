package keyring

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"lactssl/internal/db"
)

// MetadataStore 负责 crypto_keys 表的读写。
// 所有 SQL 均为包内常量，不接受外部表名或列名。
type MetadataStore struct {
	DB *db.Handle
}

// NewMetadataStore 创建元数据仓库。
func NewMetadataStore(conn *db.Handle) *MetadataStore {
	return &MetadataStore{DB: conn}
}

const keyMetadataColumns = `id,version,status,algorithm,check_value,passphrase_wrap,recovery_wrap,created_at,rotated_at,retired_at`

// Active 返回当前启用的密钥元数据；不存在时返回 nil, nil。
func (s *MetadataStore) Active(ctx context.Context) (*KeyMetadata, error) {
	row := s.DB.QueryRowContext(ctx, `SELECT `+keyMetadataColumns+` FROM crypto_keys WHERE status='active' ORDER BY created_at LIMIT 1`)
	meta, err := scanKeyMetadata(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return meta, err
}

// Get 按 ID 返回密钥元数据。
func (s *MetadataStore) Get(ctx context.Context, id string) (*KeyMetadata, error) {
	row := s.DB.QueryRowContext(ctx, `SELECT `+keyMetadataColumns+` FROM crypto_keys WHERE id=?`, id)
	meta, err := scanKeyMetadata(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return meta, err
}

// Put 写入或更新一条密钥元数据。
func (s *MetadataStore) Put(ctx context.Context, meta *KeyMetadata) error {
	if meta == nil {
		return errors.New("密钥元数据不能为空")
	}
	passphraseWrap, err := json.Marshal(meta.PassphraseWrap)
	if err != nil {
		return err
	}
	recoveryWrap, err := json.Marshal(meta.RecoveryWrap)
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO crypto_keys(
		id,version,status,algorithm,check_value,passphrase_wrap,recovery_wrap,created_at,rotated_at,retired_at
	) VALUES(?,?,?,?,?,?,?,?,?,?)
	ON CONFLICT(id) DO UPDATE SET
		version=excluded.version,
		status=excluded.status,
		algorithm=excluded.algorithm,
		check_value=excluded.check_value,
		passphrase_wrap=excluded.passphrase_wrap,
		recovery_wrap=excluded.recovery_wrap,
		rotated_at=excluded.rotated_at,
		retired_at=excluded.retired_at`,
		meta.ID, meta.Version, meta.Status, meta.Algorithm, meta.CheckValue,
		string(passphraseWrap), string(recoveryWrap), meta.CreatedAt, meta.RotatedAt, meta.RetiredAt)
	return err
}

// UpdateWraps 只更新两条包装路径，保留密钥 ID、状态与 DEK 校验值。
func (s *MetadataStore) UpdateWraps(ctx context.Context, id string, passphraseWrap, recoveryWrap WrappedDEK) error {
	passphraseJSON, err := json.Marshal(passphraseWrap)
	if err != nil {
		return err
	}
	recoveryJSON, err := json.Marshal(recoveryWrap)
	if err != nil {
		return err
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE crypto_keys SET passphrase_wrap=?,recovery_wrap=? WHERE id=?`,
		string(passphraseJSON), string(recoveryJSON), id)
	if err != nil {
		return err
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return fmt.Errorf("密钥 %s 不存在", id)
	}
	return nil
}

// SetStatus 更新密钥状态。停用时会补写 retired_at。
func (s *MetadataStore) SetStatus(ctx context.Context, id, status string) error {
	if status != "active" && status != "retired" {
		return fmt.Errorf("非法的密钥状态: %q", status)
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE crypto_keys
		SET status=?, retired_at=CASE WHEN ?='retired' THEN COALESCE(retired_at,?) ELSE retired_at END
		WHERE id=?`, status, status, time.Now().UTC(), id)
	return err
}

func scanKeyMetadata(row interface{ Scan(...any) error }) (*KeyMetadata, error) {
	var (
		meta           KeyMetadata
		passphraseJSON string
		recoveryJSON   string
		rotatedAt      sql.NullTime
		retiredAt      sql.NullTime
	)
	if err := row.Scan(&meta.ID, &meta.Version, &meta.Status, &meta.Algorithm, &meta.CheckValue,
		&passphraseJSON, &recoveryJSON, &meta.CreatedAt, &rotatedAt, &retiredAt); err != nil {
		return nil, err
	}
	if passphraseJSON != "" {
		if err := json.Unmarshal([]byte(passphraseJSON), &meta.PassphraseWrap); err != nil {
			return nil, fmt.Errorf("解析口令包装失败: %w", err)
		}
	}
	if recoveryJSON != "" {
		if err := json.Unmarshal([]byte(recoveryJSON), &meta.RecoveryWrap); err != nil {
			return nil, fmt.Errorf("解析恢复密钥包装失败: %w", err)
		}
	}
	if rotatedAt.Valid {
		value := rotatedAt.Time
		meta.RotatedAt = &value
	}
	if retiredAt.Valid {
		value := retiredAt.Time
		meta.RetiredAt = &value
	}
	return &meta, nil
}
