package store

import (
	"database/sql"
	"errors"

	"lactssl/internal/model"
)

// zotrusSM2Columns 是 zotrus_sm2_orders 的固定列顺序。
const zotrusSM2Columns = `order_id,sign_key_pem,sign_csr_der,sign_certificate_url,enc_key_pem,enc_csr_der,enc_certificate_url,created_at,updated_at`

// CreateZotrusSM2Order 保存零信 SM2 双证书订单的签名/加密材料，私钥加密落库。
func (s *Store) CreateZotrusSM2Order(orderID int64, b *model.ZotrusSM2Order) error {
	if b == nil {
		return errors.New("zotrus sm2 order is nil")
	}
	if orderID <= 0 {
		return errors.New("zotrus sm2 order id is required")
	}
	signKey, err := s.encryptSecret(b.SignKeyPEM)
	if err != nil {
		return err
	}
	encKey, err := s.encryptSecret(b.EncKeyPEM)
	if err != nil {
		return err
	}
	now := nowUTC()
	if _, err := s.DB.Exec(`INSERT OR REPLACE INTO zotrus_sm2_orders(
		order_id,sign_key_pem,sign_csr_der,sign_certificate_url,
		enc_key_pem,enc_csr_der,enc_certificate_url,created_at,updated_at
	) VALUES(?,?,?,?,?,?,?,?,?)`,
		orderID, signKey, b.SignCSRDER, b.SignCertificateURL,
		encKey, b.EncCSRDER, b.EncCertificateURL, now, now,
	); err != nil {
		return err
	}
	b.OrderID = orderID
	b.CreatedAt = now
	b.UpdatedAt = now
	return nil
}

// GetZotrusSM2Order 返回订单的 SM2 附加材料；不存在时返回 nil, nil。
func (s *Store) GetZotrusSM2Order(orderID int64) (*model.ZotrusSM2Order, error) {
	if orderID <= 0 {
		return nil, nil
	}
	row := s.DB.QueryRow(`SELECT `+zotrusSM2Columns+` FROM zotrus_sm2_orders WHERE order_id=?`, orderID)
	order, err := s.scanZotrusSM2Order(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return order, err
}

// DeleteZotrusSM2Order 删除订单的 SM2 附加材料。
func (s *Store) DeleteZotrusSM2Order(orderID int64) error {
	if orderID <= 0 {
		return nil
	}
	_, err := s.DB.Exec(`DELETE FROM zotrus_sm2_orders WHERE order_id=?`, orderID)
	return err
}

// ClearZotrusSM2Keys 清空订单的两套私钥与 CSR，用于失败订单。
func (s *Store) ClearZotrusSM2Keys(orderID int64) error {
	if orderID <= 0 {
		return nil
	}
	_, err := s.DB.Exec(`UPDATE zotrus_sm2_orders
		SET sign_key_pem='',sign_csr_der='',enc_key_pem='',enc_csr_der='',updated_at=?
		WHERE order_id=?`, nowUTC(), orderID)
	return err
}

func (s *Store) scanZotrusSM2Order(row interface{ Scan(...any) error }) (*model.ZotrusSM2Order, error) {
	var (
		order   model.ZotrusSM2Order
		signKey string
		encKey  string
	)
	if err := row.Scan(
		&order.OrderID, &signKey, &order.SignCSRDER, &order.SignCertificateURL,
		&encKey, &order.EncCSRDER, &order.EncCertificateURL,
		&order.CreatedAt, &order.UpdatedAt,
	); err != nil {
		return nil, err
	}
	// 与证书私钥一致：解密失败时置空，避免把密文当私钥使用。
	if decrypted, err := s.decryptSecret(signKey); err == nil {
		order.SignKeyPEM = decrypted
	} else {
		order.SignKeyPEM = ""
	}
	if decrypted, err := s.decryptSecret(encKey); err == nil {
		order.EncKeyPEM = decrypted
	} else {
		order.EncKeyPEM = ""
	}
	return &order, nil
}
