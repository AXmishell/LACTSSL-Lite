package store

import (
	"database/sql"
	"errors"

	"lactssl/internal/model"
)

// certificateBundleColumns 是 certificate_bundles 的固定列顺序。
// scanCertificateBundle 与批量查询共用，避免两处顺序不一致。
const certificateBundleColumns = `cert_id,bundle_type,sign_cert_pem,sign_key_pem,sign_fullchain_pem,enc_cert_pem,enc_key_pem,enc_fullchain_pem,created_at`

// CreateCertificateBundle 保存 SM2 双证书包，两个私钥加密后落库。
func (s *Store) CreateCertificateBundle(b *model.CertificateBundle) error {
	if b == nil {
		return errors.New("certificate bundle is nil")
	}
	if b.CertID <= 0 {
		return errors.New("certificate bundle cert id is required")
	}
	if b.BundleType == "" {
		b.BundleType = "sm2-dual"
	}
	signKey, err := s.encryptSecret(b.SM2SignKeyPEM)
	if err != nil {
		return err
	}
	encKey, err := s.encryptSecret(b.SM2EncKeyPEM)
	if err != nil {
		return err
	}
	now := nowUTC()
	if _, err := s.DB.Exec(`INSERT OR REPLACE INTO certificate_bundles(
		cert_id,bundle_type,sign_cert_pem,sign_key_pem,sign_fullchain_pem,
		enc_cert_pem,enc_key_pem,enc_fullchain_pem,created_at
	) VALUES(?,?,?,?,?,?,?,?,?)`,
		b.CertID, b.BundleType, b.SM2SignCertPEM, signKey, b.SM2SignFullchainPEM,
		b.SM2EncCertPEM, encKey, b.SM2EncFullchainPEM, now,
	); err != nil {
		return err
	}
	b.CreatedAt = now
	// KeyAvailable 以本次写入的明文是否存在为准，避免调用方传入不一致状态。
	b.SM2SignKeyAvailable = b.SM2SignKeyPEM != ""
	b.SM2EncKeyAvailable = b.SM2EncKeyPEM != ""
	return nil
}

// GetCertificateBundle 返回证书的 SM2 双证书包；不存在时返回 nil, nil。
func (s *Store) GetCertificateBundle(certID int64) (*model.CertificateBundle, error) {
	if certID <= 0 {
		return nil, nil
	}
	row := s.DB.QueryRow(`SELECT `+certificateBundleColumns+` FROM certificate_bundles WHERE cert_id=?`, certID)
	bundle, err := s.scanCertificateBundle(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return bundle, err
}

// DeleteCertificateBundle 删除证书的双证书包。
func (s *Store) DeleteCertificateBundle(certID int64) error {
	if certID <= 0 {
		return nil
	}
	_, err := s.DB.Exec(`DELETE FROM certificate_bundles WHERE cert_id=?`, certID)
	return err
}

// scanCertificateBundle 解密两个 SM2 私钥。
// 解密失败时把对应私钥置空，但保留 KeyAvailable 表示数据库中存在密钥。
func (s *Store) scanCertificateBundle(row interface{ Scan(...any) error }) (*model.CertificateBundle, error) {
	var (
		bundle  model.CertificateBundle
		signKey string
		encKey  string
	)
	if err := row.Scan(
		&bundle.CertID, &bundle.BundleType, &bundle.SM2SignCertPEM, &signKey,
		&bundle.SM2SignFullchainPEM, &bundle.SM2EncCertPEM, &encKey,
		&bundle.SM2EncFullchainPEM, &bundle.CreatedAt,
	); err != nil {
		return nil, err
	}
	bundle.SM2SignKeyAvailable = signKey != ""
	bundle.SM2EncKeyAvailable = encKey != ""
	if decrypted, err := s.decryptSecret(signKey); err == nil {
		bundle.SM2SignKeyPEM = decrypted
	} else {
		bundle.SM2SignKeyPEM = ""
	}
	if decrypted, err := s.decryptSecret(encKey); err == nil {
		bundle.SM2EncKeyPEM = decrypted
	} else {
		bundle.SM2EncKeyPEM = ""
	}
	return &bundle, nil
}

// attachCertificateBundle 为单张证书挂载双证书包。
func (s *Store) attachCertificateBundle(cert *model.Certificate) error {
	if cert == nil || cert.ID <= 0 {
		return nil
	}
	bundle, err := s.GetCertificateBundle(cert.ID)
	if err != nil {
		return err
	}
	if bundle != nil {
		cert.SM2Bundle = bundle
		cert.HasSM2 = true
	}
	return nil
}

// attachCertificateBundles 批量挂载双证书包，避免列表查询逐行查库。
func (s *Store) attachCertificateBundles(list []model.Certificate) error {
	if len(list) == 0 {
		return nil
	}
	index := make(map[int64]int, len(list))
	ids := make([]int64, 0, len(list))
	for i := range list {
		id := list[i].ID
		if id <= 0 {
			continue
		}
		if _, exists := index[id]; exists {
			continue
		}
		index[id] = i
		ids = append(ids, id)
	}
	bundles, err := s.loadCertificateBundles(ids)
	if err != nil {
		return err
	}
	for _, bundle := range bundles {
		if i, ok := index[bundle.CertID]; ok {
			list[i].SM2Bundle = bundle
			list[i].HasSM2 = true
		}
	}
	return nil
}

// loadCertificateBundles 分批查询双证书包，兼容单连接池限制。
func (s *Store) loadCertificateBundles(ids []int64) ([]*model.CertificateBundle, error) {
	out := make([]*model.CertificateBundle, 0, len(ids))
	for _, chunk := range chunkInt64s(ids, deleteChunkSize) {
		rows, err := s.DB.Query(`SELECT `+certificateBundleColumns+` FROM certificate_bundles WHERE cert_id IN (`+int64Placeholders(len(chunk))+`)`, int64Args(chunk)...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			bundle, err := s.scanCertificateBundle(rows)
			if err != nil {
				_ = rows.Close()
				return nil, err
			}
			out = append(out, bundle)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
	}
	return out, nil
}
