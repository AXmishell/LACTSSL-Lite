package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"lactssl/internal/model"
)

// zotrusRetryMaxAge 与 service.zotrusOrderMaxAge 保持一致：超过该时间的
// 待验证订单不再自动重试，重新运行任务会生成新订单。
const zotrusRetryMaxAge = 7 * 24 * time.Hour

// CreateZotrusOrder 保存一条等待自动 DNS 验证的零信订单。
func (s *Store) CreateZotrusOrder(order *model.ZotrusOrder) error {
	if order == nil {
		return errors.New("zotrus order is nil")
	}
	if order.TaskID <= 0 {
		return errors.New("zotrus order task id is required")
	}
	domainsJSON, err := json.Marshal(order.Domains)
	if err != nil {
		return err
	}
	challengesJSON, err := json.Marshal(order.Challenges)
	if err != nil {
		return err
	}
	encryptedKey, err := s.encryptSecret(order.KeyPEM)
	if err != nil {
		return err
	}
	if order.Status == "" {
		order.Status = model.ZotrusOrderPending
	}
	now := nowUTC()
	id, err := s.DB.InsertID(`INSERT INTO zotrus_orders(
		task_id,domains,key_type,order_url,account_uri,finalize_url,certificate_url,key_pem,csr_der,challenges,status,error,created_at,updated_at
	) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		order.TaskID, string(domainsJSON), order.KeyType, order.OrderURL, order.AccountURI, order.FinalizeURL,
		order.CertificateURL, encryptedKey, order.CSRDER, string(challengesJSON), order.Status,
		order.Error, now, now,
	)
	if err != nil {
		return err
	}
	order.ID = id
	order.CreatedAt = now
	order.UpdatedAt = now
	if order.SM2 != nil {
		if err := s.CreateZotrusSM2Order(id, order.SM2); err != nil {
			// 基础订单已写入但附加材料失败，删除刚插入的订单，避免留下
			// 缺少 SM2 材料的半成品。
			_, _ = s.DB.Exec(`DELETE FROM zotrus_orders WHERE id=?`, id)
			order.ID = 0
			return err
		}
	}
	return nil
}

// GetZotrusOrderByTask 返回任务最近一条零信订单；不存在时返回 nil, nil。
func (s *Store) GetZotrusOrderByTask(taskID int64) (*model.ZotrusOrder, error) {
	if taskID <= 0 {
		return nil, nil
	}
	row := s.DB.QueryRow(`SELECT id,task_id,domains,key_type,order_url,account_uri,finalize_url,certificate_url,key_pem,csr_der,challenges,status,error,created_at,updated_at
		FROM zotrus_orders WHERE task_id=? ORDER BY id DESC LIMIT 1`, taskID)
	order, err := s.scanZotrusOrder(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := s.attachZotrusSM2Order(order); err != nil {
		return nil, err
	}
	return order, nil
}

// ListZotrusOrdersByTask 返回任务下的全部零信订单，按新到旧排序。
// 目标流程 Beta 的每个证书组可能各有一条订单，因此不能只取最近一条。
func (s *Store) ListZotrusOrdersByTask(taskID int64) ([]*model.ZotrusOrder, error) {
	if taskID <= 0 {
		return nil, nil
	}
	rows, err := s.DB.Query(`SELECT id,task_id,domains,key_type,order_url,account_uri,finalize_url,certificate_url,key_pem,csr_der,challenges,status,error,created_at,updated_at
		FROM zotrus_orders WHERE task_id=? ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	list := make([]*model.ZotrusOrder, 0)
	for rows.Next() {
		order, scanErr := s.scanZotrusOrder(rows)
		if scanErr != nil {
			_ = rows.Close()
			return nil, scanErr
		}
		list = append(list, order)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	// 在结果集关闭后再挂载 SM2 材料，避免占满仅有的数据库连接。
	for _, order := range list {
		if err := s.attachZotrusSM2Order(order); err != nil {
			return nil, err
		}
	}
	return list, nil
}

// GetZotrusOrderByID 按主键返回零信订单。
func (s *Store) GetZotrusOrderByID(id int64) (*model.ZotrusOrder, error) {
	row := s.DB.QueryRow(`SELECT id,task_id,domains,key_type,order_url,account_uri,finalize_url,certificate_url,key_pem,csr_der,challenges,status,error,created_at,updated_at
		FROM zotrus_orders WHERE id=?`, id)
	order, err := s.scanZotrusOrder(row)
	if err != nil {
		return nil, err
	}
	if err := s.attachZotrusSM2Order(order); err != nil {
		return nil, err
	}
	return order, nil
}

// DueZotrusRetries 返回需要后台自动重试验证的零信订单。
// 只挑选任务处于 waiting_dns、订单仍为 pending/verifying、订单 updated_at
// 早于 now（调用方传入 now-2m 冷却时间）且未超过最大订单年龄的记录。
func (s *Store) DueZotrusRetries(now time.Time, limit int) ([]model.ZotrusRetry, error) {
	if limit <= 0 {
		limit = 10
	}
	rows, err := s.DB.Query(`SELECT o.task_id,MAX(o.id) FROM zotrus_orders o
		JOIN tasks t ON t.id=o.task_id
		WHERE o.status IN (?,?) AND t.status='waiting_dns'
			AND o.updated_at<=? AND o.created_at>=?
		GROUP BY o.task_id
		ORDER BY MIN(o.updated_at) LIMIT ?`,
		model.ZotrusOrderPending, model.ZotrusOrderVerifying, now, now.Add(-zotrusRetryMaxAge), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]model.ZotrusRetry, 0)
	for rows.Next() {
		var item model.ZotrusRetry
		if err := rows.Scan(&item.TaskID, &item.OrderID); err != nil {
			return nil, err
		}
		list = append(list, item)
	}
	return list, rows.Err()
}

// ListStaleZotrusOrders 返回创建时间早于 before 且仍未完成验证的零信订单。
// 只读取过期判定与清理 DNS 记录所需的字段，不加载私钥材料。
func (s *Store) ListStaleZotrusOrders(before time.Time, limit int) ([]model.ZotrusOrder, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.DB.Query(`SELECT id,task_id,domains,challenges,status,created_at,updated_at
		FROM zotrus_orders WHERE status IN (?,?) AND created_at<? ORDER BY id LIMIT ?`,
		model.ZotrusOrderPending, model.ZotrusOrderVerifying, before, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := make([]model.ZotrusOrder, 0)
	for rows.Next() {
		var (
			order          model.ZotrusOrder
			domainsJSON    string
			challengesJSON string
		)
		if err := rows.Scan(&order.ID, &order.TaskID, &domainsJSON, &challengesJSON,
			&order.Status, &order.CreatedAt, &order.UpdatedAt); err != nil {
			return nil, err
		}
		if domainsJSON != "" {
			_ = json.Unmarshal([]byte(domainsJSON), &order.Domains)
		}
		if challengesJSON != "" {
			_ = json.Unmarshal([]byte(challengesJSON), &order.Challenges)
		}
		if order.Domains == nil {
			order.Domains = []string{}
		}
		if order.Challenges == nil {
			order.Challenges = []model.ZotrusChallenge{}
		}
		list = append(list, order)
	}
	return list, rows.Err()
}

// TouchZotrusOrder 只更新订单的 updated_at，用于自动重试开始时立即进入冷却，
// 避免记录写入失败时被调度器每轮 tick 反复触发。
func (s *Store) TouchZotrusOrder(id int64) error {
	if id <= 0 {
		return nil
	}
	_, err := s.DB.Exec(`UPDATE zotrus_orders SET updated_at=? WHERE id=?`, nowUTC(), id)
	return err
}

// TouchZotrusOrdersByTask 刷新任务下所有待验证订单的 updated_at。
// 目标流程 Beta 可能同时有多个证书组订单，重试时应整体进入冷却。
func (s *Store) TouchZotrusOrdersByTask(taskID int64) error {
	if taskID <= 0 {
		return nil
	}
	_, err := s.DB.Exec(`UPDATE zotrus_orders SET updated_at=? WHERE task_id=? AND status IN (?,?)`,
		nowUTC(), taskID, model.ZotrusOrderPending, model.ZotrusOrderVerifying)
	return err
}

// attachZotrusSM2Order 在订单存在 SM2 附加记录时挂载；非 SM2 订单保持不变。
func (s *Store) attachZotrusSM2Order(order *model.ZotrusOrder) error {
	if order == nil || order.ID <= 0 {
		return nil
	}
	sm2, err := s.GetZotrusSM2Order(order.ID)
	if err != nil {
		return err
	}
	if sm2 != nil {
		order.SM2 = sm2
	}
	return nil
}

func (s *Store) scanZotrusOrder(row interface{ Scan(...any) error }) (*model.ZotrusOrder, error) {
	var (
		order          model.ZotrusOrder
		domainsJSON    string
		challengesJSON string
		encryptedKey   string
	)
	if err := row.Scan(
		&order.ID, &order.TaskID, &domainsJSON, &order.KeyType, &order.OrderURL, &order.AccountURI,
		&order.FinalizeURL, &order.CertificateURL, &encryptedKey, &order.CSRDER,
		&challengesJSON, &order.Status, &order.Error, &order.CreatedAt, &order.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if domainsJSON != "" {
		_ = json.Unmarshal([]byte(domainsJSON), &order.Domains)
	}
	if challengesJSON != "" {
		_ = json.Unmarshal([]byte(challengesJSON), &order.Challenges)
	}
	if encryptedKey != "" {
		decrypted, err := s.decryptSecret(encryptedKey)
		if err != nil {
			return nil, err
		}
		order.KeyPEM = decrypted
	}
	return &order, nil
}

// UpdateZotrusOrderStatus 更新订单状态、证书 URL 与错误信息。
func (s *Store) UpdateZotrusOrderStatus(id int64, status, certificateURL, message string) error {
	query := `UPDATE zotrus_orders SET status=?,certificate_url=?,error=?,updated_at=? WHERE id=?`
	args := []any{status, certificateURL, message, nowUTC(), id}
	if status == model.ZotrusOrderFailed {
		// 失败订单不再重试，及时清掉私钥与 CSR，减少密钥驻留。
		query = `UPDATE zotrus_orders SET status=?,certificate_url=?,error=?,key_pem='',csr_der='',updated_at=? WHERE id=?`
	}
	res, err := s.DB.Exec(query, args...)
	if err != nil {
		return err
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return sql.ErrNoRows
	}
	if status == model.ZotrusOrderFailed {
		return s.ClearZotrusSM2Keys(id)
	}
	return nil
}

// UpdateZotrusOrderChallenges 更新每条验证记录的状态。
func (s *Store) UpdateZotrusOrderChallenges(id int64, challenges []model.ZotrusChallenge, status, message string) error {
	payload, err := json.Marshal(challenges)
	if err != nil {
		return err
	}
	query := `UPDATE zotrus_orders SET challenges=?,status=?,error=?,updated_at=? WHERE id=?`
	args := []any{string(payload), status, message, nowUTC(), id}
	if status == model.ZotrusOrderFailed {
		query = `UPDATE zotrus_orders SET challenges=?,status=?,error=?,key_pem='',csr_der='',updated_at=? WHERE id=?`
	}
	res, err := s.DB.Exec(query, args...)
	if err != nil {
		return err
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return sql.ErrNoRows
	}
	if status == model.ZotrusOrderFailed {
		return s.ClearZotrusSM2Keys(id)
	}
	return nil
}

// DeleteZotrusOrder 删除指定订单及其 SM2 附加材料。
func (s *Store) DeleteZotrusOrder(id int64) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM zotrus_sm2_orders WHERE order_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM zotrus_orders WHERE id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteZotrusOrderByTask 删除任务下的零信订单，用于任务删除或重新生成记录。
func (s *Store) DeleteZotrusOrderByTask(taskID int64) error {
	if taskID <= 0 {
		return nil
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM zotrus_sm2_orders WHERE order_id IN (SELECT id FROM zotrus_orders WHERE task_id=?)`, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM zotrus_orders WHERE task_id=?`, taskID); err != nil {
		return err
	}
	return tx.Commit()
}
