package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	dnsprovider "lactssl/internal/acme/client"
	"lactssl/internal/acme/main"
	"lactssl/internal/acme/zotrus"
	"lactssl/internal/certcrypto"
	"lactssl/internal/i18n"
	"lactssl/internal/model"
)

const (
	// 零信验证记录由服务端 tokenPath 决定，由 DNS 账户自动写入。
	zotrusPollInterval = 5 * time.Second
	zotrusPollTimeout  = 5 * time.Minute
	// 超过该时间的待验证订单视为已过期；重新运行任务会生成新订单。
	zotrusOrderMaxAge = 7 * 24 * time.Hour
)

// errZotrusOrderNeedsRebuild 表示持久化订单缺少可用字段或记录类型不匹配，
// 无法继续验证，必须清理后按快速订单流程重建。
var errZotrusOrderNeedsRebuild = errors.New("zotrus order needs to be rebuilt")

// zotrusPersistedOrder 表示订单已经写入 Store，可以安全更新状态。
// HTTP-01 的 SM2 快速订单是 transient 的（ID=0），不能按主键更新。
func zotrusPersistedOrder(order *model.ZotrusOrder) bool {
	return order != nil && order.ID > 0
}

// updateZotrusOrderStatus 仅在订单已持久化时更新状态，transient 订单一律跳过。
func (m *Manager) updateZotrusOrderStatus(order *model.ZotrusOrder, status, certificateURL, message string) error {
	if !zotrusPersistedOrder(order) {
		return nil
	}
	return m.Store.UpdateZotrusOrderStatus(order.ID, status, certificateURL, message)
}

// updateZotrusOrderChallenges 仅在订单已持久化时更新挑战记录。
func (m *Manager) updateZotrusOrderChallenges(order *model.ZotrusOrder, status, message string) error {
	if !zotrusPersistedOrder(order) {
		return nil
	}
	return m.Store.UpdateZotrusOrderChallenges(order.ID, order.Challenges, status, message)
}

// zotrusOrderWaitTimeout 为轮询超时生成错误：持久化订单返回 StillPending，
// 让调度器继续重试；transient 订单没有数据库记录，只能返回普通超时错误。
func zotrusOrderWaitTimeout(order *model.ZotrusOrder, label string) error {
	if zotrusPersistedOrder(order) {
		return &ZotrusStillPendingError{OrderID: order.ID}
	}
	orderURL := ""
	if order != nil {
		orderURL = order.OrderURL
	}
	return fmt.Errorf("timeout waiting for %s order %s", label, orderURL)
}

// ZotrusPendingError 保留用于兼容旧的等待错误类型。零信创建流程已改为
// 自动写入 DNS 记录，不再从创建分支返回该错误。
type ZotrusPendingError struct {
	Order *model.ZotrusOrder
}

func (e *ZotrusPendingError) Error() string {
	return "zero trust order is waiting for DNS validation"
}

func (e *ZotrusPendingError) LocalizedMessage() (string, map[string]any) {
	return "task.message.waiting_dns", nil
}

// ZotrusStillPendingError 表示零信在本次轮询窗口内仍未完成验证。
// 任务保持等待状态，后台调度会保留已写入的记录并自动重试。
type ZotrusStillPendingError struct {
	OrderID int64
}

func (e *ZotrusStillPendingError) Error() string {
	return "zero trust order is still pending DNS validation"
}

func (e *ZotrusStillPendingError) LocalizedMessage() (string, map[string]any) {
	return "service.zotrus.still_pending", nil
}

// GetZotrusOrder 返回任务当前的零信订单（不包含私钥与 CSR）。
func (m *Manager) GetZotrusOrder(taskID int64) (*model.ZotrusOrder, error) {
	order, err := m.Store.GetZotrusOrderByTask(taskID)
	if err != nil {
		return nil, err
	}
	if order == nil {
		return nil, i18n.E("service.zotrus.order_missing")
	}
	return order, nil
}

// ResetZotrusOrder 删除任务下的零信订单，供“重新生成验证记录”使用。
// 删除前先清理订单写入的 DNS 记录，避免旧记录残留造成验证冲突。
func (m *Manager) ResetZotrusOrder(taskID int64) error {
	if taskID <= 0 {
		return i18n.E("task.error.not_found")
	}
	orders, err := m.Store.ListZotrusOrdersByTask(taskID)
	if err != nil {
		return err
	}
	for _, order := range orders {
		m.cleanupZotrusOrderDNSRecords(order)
	}
	return m.Store.DeleteZotrusOrderByTask(taskID)
}

// ResetStaleZotrusOrder 在任务域名或私钥类型变化后丢弃旧订单，
// 避免用户继续验证一张与当前任务不匹配的证书。
func (m *Manager) ResetStaleZotrusOrder(task *model.Task) bool {
	if task == nil || task.CAPoolID != 0 || strings.TrimSpace(task.CA) != "zotrus" {
		return false
	}
	// 目标流程 Beta 的域名在运行时才确定，不能拿保存时的空域名列表
	// 判断订单过期；匹配与淘汰在签发阶段按证书组完成。
	if model.IsTargetFlow(task.FlowMode) {
		return false
	}
	order, err := m.Store.GetZotrusOrderByTask(task.ID)
	if err != nil || order == nil {
		return false
	}
	if !sameDomainSet(order.Domains, task.Domains) || order.KeyType != zotrusOrderKeyType(task.KeyType) {
		// 旧订单的验证记录不再适用，删除订单前先尽量清理，避免残留记录。
		m.cleanupZotrusOrderDNSRecords(order)
		_ = m.Store.DeleteZotrusOrder(order.ID)
		return true
	}
	return false
}

// zotrusOrderKeyType 把任务私钥类型转换为零信订单中持久化的类型。
// 标准证书继续保存 P256/P384/2048/4096；SM2 使用独立的 sm2。
func zotrusOrderKeyType(value string) string {
	if strings.EqualFold(strings.TrimSpace(value), "sm2") {
		return "sm2"
	}
	return string(certificateKeyType(value))
}

// createZotrusOrder 为普通流程创建零信订单，并复用同一任务下尚未过期的
// 同域名订单。目标流程 Beta 可能同时存在多个证书组订单，需要使用
// createZotrusOrderCore 按域名集合分别查找/创建。
func (m *Manager) createZotrusOrder(ctx context.Context, task *model.Task, ca CADef, domains []string, keyType certcrypto.KeyType, email, eabKid, eabHMAC string) (*model.ZotrusOrder, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// 同一任务重复运行时复用尚未过期的快速订单，避免不断产生 pending 订单。
	// 旧版订单带有非空 FinalizeURL，且挑战字段可能缺失，统一视为不兼容并重建。
	if existing, err := m.Store.GetZotrusOrderByTask(task.ID); err != nil {
		return nil, err
	} else if existing != nil {
		if zotrusOrderReusable(existing, domains, string(keyType), time.Now()) {
			return existing, nil
		}
		// 旧订单不再复用：先清理它写入的验证记录，再删除订单。
		m.cleanupZotrusOrderDNSRecords(existing)
		if err := m.Store.DeleteZotrusOrder(existing.ID); err != nil {
			return nil, err
		}
	}

	return m.createZotrusOrderCore(ctx, task, ca, domains, keyType, email, eabKid, eabHMAC)
}

// createZotrusOrderCore 创建并持久化一条新的零信标准 ACME 订单，
// 不检查任务下已有订单，调用方负责决定复用还是新建。
func (m *Manager) createZotrusOrderCore(ctx context.Context, task *model.Task, ca CADef, domains []string, keyType certcrypto.KeyType, email, eabKid, eabHMAC string) (*model.ZotrusOrder, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	for _, domain := range domains {
		domain = strings.TrimSpace(domain)
		if strings.HasPrefix(domain, "*.") {
			return nil, i18n.E("service.zotrus.wildcard_unsupported")
		}
		if net.ParseIP(domain) != nil {
			return nil, i18n.E("service.zotrus.ip_unsupported")
		}
	}

	// 先完成账户注册，拿到 account URI 与账户私钥。
	_, user, err := m.newACMEClient(ctx, ca, email, certcrypto.EC256, nil, eabKid, eabHMAC)
	if err != nil {
		return nil, err
	}
	if user == nil || user.reg == nil || strings.TrimSpace(user.reg.URI) == "" {
		return nil, i18n.E("service.zotrus.account_missing")
	}

	// 零信标准证书同样是快速订单：newOrder 时提交 CSR，并通过
	// identifier.challengeType=dns-01 选择 DNS 验证。挑战通过后服务端直接
	// 签发证书，不再经过 finalize。
	privateKey, err := certcrypto.GeneratePrivateKey(keyType)
	if err != nil {
		return nil, i18n.Wrap("service.zotrus.csr_failed", err, "error", err.Error())
	}
	csrDER, err := certcrypto.CreateCSR(privateKey, zotrusCSROptions(domains))
	if err != nil {
		return nil, i18n.Wrap("service.zotrus.csr_failed", err, "error", err.Error())
	}

	sm2Client, err := zotrusacme.NewSM2ClientWithContext(ctx, caDirectoryURL(ca, keyType), user.key, user.reg.URI)
	if err != nil {
		return nil, err
	}
	notBefore := time.Now().UTC()
	orderResp, orderURL, err := sm2Client.NewOrderWithCSR(domains, zotrusacme.ChallengeDNS01, csrDER, notBefore, notBefore.Add(90*24*time.Hour))
	if err != nil {
		return nil, i18n.Wrap("service.zotrus.order_create_failed", err, "error", err.Error())
	}
	orderURL = strings.TrimSpace(orderURL)
	if orderURL == "" {
		return nil, i18n.E("service.zotrus.order_url_missing")
	}

	// authorization 仍需使用标准 ACME 客户端读取；零信扩展字段
	// tokenPath/tokenType 决定最终写入 TXT 还是 CNAME 记录。
	client, err := zotrusacme.NewClient(ctx, caDirectoryURL(ca, keyType), user.key, user.reg.URI)
	if err != nil {
		return nil, err
	}

	challenges := make([]model.ZotrusChallenge, 0, len(orderResp.Authorizations))
	for _, rawAuthzURL := range orderResp.Authorizations {
		authzURL := zotrusacme.ResolveURL(orderURL, rawAuthzURL)
		challenge, err := m.zotrusChallengeForAuthz(client, authzURL, domains)
		if err != nil {
			return nil, err
		}
		challenges = append(challenges, challenge)
	}
	if len(challenges) == 0 {
		return nil, i18n.E("service.zotrus.challenge_missing")
	}

	pending := &model.ZotrusOrder{
		TaskID:     task.ID,
		Domains:    append([]string(nil), domains...),
		KeyType:    string(keyType),
		OrderURL:   orderURL,
		AccountURI: user.reg.URI,
		// 快速订单不保存 finalize URL：这是新版订单的标记，旧版订单通常
		// 带非空 FinalizeURL，复用时据此判定为不兼容并重建。
		FinalizeURL:    "",
		CertificateURL: zotrusacme.ResolveURL(orderURL, orderResp.Certificate),
		KeyPEM:         string(certcrypto.PEMEncode(privateKey)),
		CSRDER:         base64.RawURLEncoding.EncodeToString(csrDER),
		Challenges:     challenges,
		Status:         model.ZotrusOrderPending,
	}
	if err := m.Store.CreateZotrusOrder(pending); err != nil {
		return nil, i18n.Wrap("service.zotrus.order_save_failed", err, "error", err.Error())
	}
	logger().Info("零信订单已创建", "task_id", task.ID, "order_id", pending.ID, "order_url", orderURL, "challenges", len(challenges))
	return pending, nil
}

// findReusableZotrusOrderByDomains 在目标流程 Beta 中按证书组域名集合
// 查找可继续验证的订单。一个任务可能同时存在多个证书组订单，因此不能只
// 看最近一条记录。
func (m *Manager) findReusableZotrusOrderByDomains(taskID int64, domains []string, keyType string) (*model.ZotrusOrder, error) {
	orders, err := m.Store.ListZotrusOrdersByTask(taskID)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	for _, order := range orders {
		if order == nil {
			continue
		}
		// 只处理当前证书组的 pending/verifying 订单，避免误删其它证书组。
		if order.Status != model.ZotrusOrderPending && order.Status != model.ZotrusOrderVerifying {
			continue
		}
		if now.Sub(order.CreatedAt) >= zotrusOrderMaxAge {
			continue
		}
		if order.KeyType != keyType || !sameDomainSet(order.Domains, domains) {
			continue
		}
		if !zotrusOrderReusable(order, domains, keyType, now) {
			// 旧版 finalize 订单或字段缺失的订单无法完成，清理后重建。
			m.cleanupZotrusOrderDNSRecords(order)
			if err := m.Store.DeleteZotrusOrder(order.ID); err != nil {
				return nil, err
			}
			continue
		}
		return order, nil
	}
	return nil, nil
}

// zotrusOrderReusable 判断订单是否可以继续验证。新快速订单不保存
// FinalizeURL，因此非空 FinalizeURL 视为旧版订单；挑战字段必须完整，
// 且记录类型与 TokenType 一致。
func zotrusOrderReusable(order *model.ZotrusOrder, domains []string, keyType string, now time.Time) bool {
	if order == nil {
		return false
	}
	if order.Status != model.ZotrusOrderPending && order.Status != model.ZotrusOrderVerifying {
		return false
	}
	if now.Sub(order.CreatedAt) >= zotrusOrderMaxAge {
		return false
	}
	if order.KeyType != keyType || !sameDomainSet(order.Domains, domains) {
		return false
	}
	return zotrusOrderCompatible(order)
}

// zotrusOrderCompatible 检查持久化订单是否仍能按快速订单流程完成。
func zotrusOrderCompatible(order *model.ZotrusOrder) bool {
	if order == nil || strings.TrimSpace(order.OrderURL) == "" {
		return false
	}
	// 新版快速订单始终把 FinalizeURL 置空，非空即为旧版 finalize 订单。
	if strings.TrimSpace(order.FinalizeURL) != "" {
		return false
	}
	if len(order.Challenges) == 0 {
		return false
	}
	for _, challenge := range order.Challenges {
		if challenge.Status == acme.StatusValid {
			continue
		}
		if !zotrusChallengeUsable(challenge) {
			return false
		}
	}
	return true
}

// ensureReusableZotrusOrder 在续跑持久化订单前复核兼容性。旧版订单无法
// 完成时直接清理并删除，返回入口必须重新运行任务以按新流程重建。
func (m *Manager) ensureReusableZotrusOrder(order *model.ZotrusOrder) error {
	if !zotrusPersistedOrder(order) {
		// transient 订单不存在复用问题。
		return nil
	}
	if zotrusOrderCompatible(order) {
		return nil
	}
	logger().Warn("零信旧版订单无法继续验证，删除后等待重建", "task_id", order.TaskID, "order_id", order.ID, "finalize_url", order.FinalizeURL)
	m.cleanupZotrusOrderDNSRecords(order)
	if err := m.Store.DeleteZotrusOrder(order.ID); err != nil {
		return err
	}
	return i18n.E("service.zotrus.order_stale")
}

// presentZotrusRecords 自动写入零信待验证记录。
// 零信只支持自动 DNS 流程；返回的 cleanup 会按写入的逆序尽力清理记录，
// enabled 表示任务是否配置了可用的 DNS 账户或路由。
func (m *Manager) presentZotrusRecords(task *model.Task, order *model.ZotrusOrder) (cleanup func(), enabled bool, err error) {
	cleanup = func() {}
	if task == nil || order == nil {
		return cleanup, false, nil
	}
	if task.DNSAccountID <= 0 && len(task.DNSRoutes) == 0 {
		// 目标流程 Beta 的域名在运行时发现，通常依赖全局域名绑定自动路由；
		// 只有既没有显式账户也没有任何启用绑定时才视为缺少 DNS 能力。
		bindings, bindErr := m.Store.ListEnabledDNSZoneBindings()
		if bindErr != nil {
			return cleanup, false, bindErr
		}
		if len(bindings) == 0 {
			return cleanup, false, nil
		}
	}
	enabled = true

	// 旧版本把零信 CNAME 记录误存成 TXT。重新运行任务时会复用旧订单，
	// 这里在写入前按 tokenType/tokenPath 修正记录类型；显式 TXT 订单保持不变。
	if changed, normalizeErr := normalizeZotrusChallengeRecordTypes(order.Challenges); normalizeErr != nil {
		return cleanup, enabled, normalizeErr
	} else if changed {
		if updateErr := m.updateZotrusOrderChallenges(order, order.Status, order.Error); updateErr != nil {
			logger().Warn("零信验证记录类型持久化失败", "task_id", task.ID, "order_id", order.ID, "error", SafeError(updateErr))
		}
	}
	// 归一化后仍缺少可用验证信息的历史订单直接失败，避免写入错误记录。
	// 已 valid 的 authorization 不参与记录校验，也不会有 RecordName。
	for index := range order.Challenges {
		challenge := &order.Challenges[index]
		if challenge.Status == acme.StatusValid {
			continue
		}
		if strings.TrimSpace(challenge.RecordName) == "" {
			continue
		}
		if recordErr := validateZotrusChallenge(*challenge); recordErr != nil {
			logger().Warn("零信历史订单缺少可用的验证信息", "task_id", task.ID, "order_id", order.ID, "domain", challenge.Domain, "record_type", challenge.RecordType, "token_type", challenge.TokenType, "token_path", challenge.TokenPath)
			return cleanup, enabled, recordErr
		}
	}

	routes, err := m.resolveTaskDNSRoutes(task, model.PipelineConfig{}, order.Domains)
	if err != nil {
		return cleanup, enabled, err
	}
	accountIDs := DNSRouteAccountIDs(routes)
	accounts := make(map[int64]*model.DNSAccount, len(accountIDs))
	for _, accountID := range accountIDs {
		if accounts[accountID] != nil {
			continue
		}
		account, accountErr := m.Store.GetDNSAccount(accountID)
		if accountErr != nil {
			return cleanup, enabled, i18n.E("service.acme.dns_account_not_found", "id", accountID)
		}
		accounts[accountID] = account
	}

	provider, undo, providerErr := newRoutedDNSProvider(routes, accounts)
	if providerErr != nil {
		return cleanup, enabled, providerErr
	}
	// 登记本订单写入的 DNS 记录，供成功后清理与异常恢复对账使用。
	provider.onPresented = func(accountID int64, record dnsprovider.Record) {
		m.trackDNSPresentedRecord(task.ID, order.ID, accountID, record, "zotrus")
	}
	provider.onCleaned = func(record dnsprovider.Record) {
		m.trackDNSCleanedRecord(task.ID, order.ID, record)
	}
	provider.onCleanupFailed = func(accountID int64, record dnsprovider.Record, cleanupErr error) {
		m.trackDNSCleanupFailure(task.ID, order.ID, record, cleanupErr)
	}
	writer := dnsprovider.RecordWriter(provider)

	presented := make([]dnsprovider.Record, 0, len(order.Challenges))
	cleaned := false
	cleanup = func() {
		if cleaned {
			return
		}
		cleaned = true
		unlock := m.lockDNSAccounts(accountIDs)
		for index := len(presented) - 1; index >= 0; index-- {
			record := presented[index]
			if cleanErr := writer.CleanUpRecord(record); cleanErr != nil {
				logger().Warn("零信 DNS 记录清理失败", "task_id", task.ID, "name", record.Name, "type", record.Type, "error", SafeError(cleanErr))
			}
		}
		unlock()
		undo()
	}

	unlock := m.lockDNSAccounts(accountIDs)
	defer unlock()
	for _, challenge := range order.Challenges {
		if strings.TrimSpace(challenge.RecordName) == "" {
			continue
		}
		record := dnsprovider.Record{
			Domain: challenge.Domain,
			Name:   challenge.RecordName,
			Type:   challenge.RecordType,
			Value:  challenge.RecordValue,
			Token:  challenge.Token,
		}
		if record.Type == "CNAME" {
			// 旧版本曾在同一名称写入 TXT，CNAME 与 TXT 不能共存。
			// 写入前尽力清理同值的历史 TXT，避免升级后持续冲突。
			legacy := record
			legacy.Type = "TXT"
			if cleanErr := writer.CleanUpRecord(legacy); cleanErr != nil {
				logger().Warn("零信历史 TXT 记录清理失败", "task_id", task.ID, "name", legacy.Name, "error", SafeError(cleanErr))
			}
		}
		if presentErr := writer.PresentRecord(record); presentErr != nil {
			logger().Warn("零信 DNS 记录写入失败", "task_id", task.ID, "name", record.Name, "type", record.Type, "error", SafeError(presentErr))
			// 写入失败可能已留下部分内容，立即尝试清理；清理失败的回调会
			// 把跟踪记录转为待清理，由后台调度继续重试。
			if cleanErr := writer.CleanUpRecord(record); cleanErr != nil {
				logger().Warn("零信 DNS 记录写入失败后清理失败", "task_id", task.ID, "name", record.Name, "type", record.Type, "error", SafeError(cleanErr))
			}
			return cleanup, enabled, i18n.Wrap("service.acme.dns01_config_failed", presentErr, "error", presentErr.Error())
		}
		presented = append(presented, record)
		logger().Info("零信 DNS 记录已写入", "task_id", task.ID, "domain", challenge.Domain, "name", record.Name, "type", record.Type, "value", challenge.RecordValue)
	}
	return cleanup, enabled, nil
}

// prepareZotrusRecords 强制要求自动 DNS 可用，并写入本次订单的验证记录。
// 零信不再提供手动添加记录的流程：缺少路由或 DNS 插件不支持写入时直接失败，
// 调用方必须在返回错误前清理可能已写入的部分记录。
func (m *Manager) prepareZotrusRecords(task *model.Task, order *model.ZotrusOrder) (func(), error) {
	cleanup, enabled, err := m.presentZotrusRecords(task, order)
	if err != nil {
		cleanup()
		if errors.Is(err, errZotrusOrderNeedsRebuild) {
			logger().Warn("零信订单需要重建", "task_id", task.ID, "order_id", order.ID, "error", SafeError(err))
			// 确定性不兼容订单不能在下次运行时继续复用，否则会反复失败。
			// 先清理已写入的记录，再删除订单，让调用方重新创建快速订单。
			m.cleanupZotrusOrderDNSRecords(order)
			if zotrusPersistedOrder(order) {
				if deleteErr := m.Store.DeleteZotrusOrder(order.ID); deleteErr != nil {
					logger().Warn("零信不兼容订单删除失败", "task_id", task.ID, "order_id", order.ID, "error", SafeError(deleteErr))
				}
			}
			return func() {}, i18n.E("service.zotrus.order_stale")
		}
		logger().Warn("零信 DNS 记录自动写入失败", "task_id", task.ID, "error", SafeError(err))
		return func() {}, i18n.Wrap("service.zotrus.auto_dns_unsupported", err, "error", err.Error())
	}
	if !enabled {
		cleanup()
		return func() {}, i18n.E("service.zotrus.dns_required")
	}
	return cleanup, nil
}

// waitZotrusRecords 在自动写入后等待验证记录在本地解析器中可见。
// 零信的验证窗口较短，先等待传播可以减少刚写完就提交导致的失败。
func (m *Manager) waitZotrusRecords(ctx context.Context, order *model.ZotrusOrder) {
	if order == nil {
		return
	}
	deadline := time.Now().Add(90 * time.Second)
	for _, challenge := range order.Challenges {
		recordType := strings.ToUpper(strings.TrimSpace(challenge.RecordType))
		name := strings.TrimSuffix(strings.TrimSpace(challenge.RecordName), ".")
		if name == "" || challenge.RecordValue == "" {
			continue
		}
		switch recordType {
		case "CNAME", "TXT":
		default:
			continue
		}
		for {
			if zotrusDNSRecordVisible(ctx, recordType, name, challenge.RecordValue) {
				break
			}
			if time.Now().After(deadline) {
				logger().Warn("零信 DNS 记录传播等待超时", "name", name, "type", recordType, "value", challenge.RecordValue)
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
	}
}

// zotrusDNSRecordVisible 检查本地解析器是否已能看到刚写入的验证记录。
func zotrusDNSRecordVisible(ctx context.Context, recordType, name, value string) bool {
	switch recordType {
	case "CNAME":
		target, err := net.DefaultResolver.LookupCNAME(ctx, name)
		return err == nil && sameDNSName(target, value)
	case "TXT":
		values, err := net.DefaultResolver.LookupTXT(ctx, name)
		return err == nil && containsString(values, value)
	default:
		return true
	}
}

func sameDNSName(left, right string) bool {
	normalize := func(value string) string {
		return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	}
	return normalize(left) == normalize(right)
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// zotrusQuickOrderPollOutcome 描述零信快速订单轮询到某个状态后的动作。
// 零信在 newOrder 时已经提交 CSR，挑战通过后直接签发，因此即使订单返回
// ready 也绝不调用 finalize：只有证书已可用时下载，否则继续等待。
type zotrusQuickOrderPollOutcome int

const (
	zotrusQuickOrderWait zotrusQuickOrderPollOutcome = iota
	zotrusQuickOrderDownload
	zotrusQuickOrderInvalid
	zotrusQuickOrderUnexpected
)

func zotrusQuickOrderPoll(status, certificateURL string) zotrusQuickOrderPollOutcome {
	switch status {
	case acme.StatusValid:
		return zotrusQuickOrderDownload
	case acme.StatusReady:
		if strings.TrimSpace(certificateURL) != "" {
			return zotrusQuickOrderDownload
		}
		return zotrusQuickOrderWait
	case acme.StatusInvalid, acme.StatusExpired, acme.StatusDeactivated, acme.StatusRevoked:
		// 这些状态都是终态，必须标记失败，不能继续保留 pending/verifying。
		return zotrusQuickOrderInvalid
	case acme.StatusPending, acme.StatusProcessing:
		return zotrusQuickOrderWait
	default:
		return zotrusQuickOrderUnexpected
	}
}

// completeZotrusOrder 在 DNS 记录自动写入后继续订单：提交挑战并轮询订单，
// 服务端签发后直接下载证书。零信快速订单没有 finalize 阶段。
func (m *Manager) completeZotrusOrder(ctx context.Context, ca CADef, keyType certcrypto.KeyType, email string, order *model.ZotrusOrder) (*ACMEResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if order == nil {
		return nil, i18n.E("service.zotrus.order_missing")
	}
	if err := m.ensureReusableZotrusOrder(order); err != nil {
		return nil, err
	}
	user, err := m.loadACMEUser(ca.Value, email)
	if err != nil {
		return nil, err
	}
	accountURI := strings.TrimSpace(order.AccountURI)
	if accountURI == "" {
		return nil, i18n.E("service.zotrus.account_missing")
	}

	client, err := zotrusacme.NewClient(ctx, caDirectoryURL(ca, keyType), user.key, accountURI)
	if err != nil {
		return nil, err
	}
	sm2Client, err := zotrusacme.NewSM2ClientWithContext(ctx, caDirectoryURL(ca, keyType), user.key, accountURI)
	if err != nil {
		return nil, err
	}

	if err := m.updateZotrusOrderStatus(order, model.ZotrusOrderVerifying, order.CertificateURL, ""); err != nil {
		return nil, err
	}

	// 提交尚未完成的挑战。重复提交可能返回 authorization must be pending，
	// 这类错误不阻断后续轮询，真正的结论以订单状态为准。
	if err := m.submitZotrusChallenges(client, order); err != nil {
		return nil, err
	}

	deadline := time.Now().Add(zotrusPollTimeout)
	lastStatus := ""
	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}

		current, err := sm2Client.FetchOrder(order.OrderURL)
		if err != nil {
			return nil, i18n.Wrap("service.zotrus.order_poll_failed", err, "error", err.Error())
		}
		if current.Status != lastStatus {
			lastStatus = current.Status
			logger().Info("零信订单状态变化", "order_id", order.ID, "status", current.Status)
		}

		switch zotrusQuickOrderPoll(current.Status, current.Certificate) {
		case zotrusQuickOrderDownload:
			certURL := zotrusacme.ResolveURL(order.OrderURL, current.Certificate)
			if certURL == "" {
				certURL = strings.TrimSpace(order.CertificateURL)
			}
			return m.downloadZotrusCertificate(client, order, certURL)
		case zotrusQuickOrderInvalid:
			message := zotrusProblemText(current.Error)
			if message == "" {
				message = current.Status
			}
			_ = m.updateZotrusOrderStatus(order, model.ZotrusOrderFailed, "", message)
			return nil, i18n.E("service.zotrus.order_invalid", "error", message)
		case zotrusQuickOrderUnexpected:
			return nil, i18n.E("service.zotrus.order_status_unexpected", "status", current.Status)
		}
		// pending/processing，或 ready 但证书尚未就绪：继续等待，不 finalize。

		if time.Now().After(deadline) {
			_ = m.updateZotrusOrderChallenges(order, model.ZotrusOrderPending, "")
			return nil, zotrusOrderWaitTimeout(order, "zotrus")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(zotrusPollInterval):
		}
	}
}

// submitZotrusChallenges 提交订单中尚未完成的 dns-01 挑战。
// 重复提交可能返回 authorization must be pending，这类错误只记录告警，
// 真正的结论仍以订单/授权状态为准。
func (m *Manager) submitZotrusChallenges(client *zotrusacme.Client, order *model.ZotrusOrder) error {
	for index := range order.Challenges {
		challenge := &order.Challenges[index]
		if challenge.Status == acme.StatusValid || strings.TrimSpace(challenge.ChallengeURL) == "" {
			continue
		}
		if challengeErr := client.SubmitChallenge(challenge.ChallengeURL); challengeErr != nil {
			var problem *acme.ProblemDetails
			if errors.As(challengeErr, &problem) {
				switch problem.Type {
				case "urn:ietf:params:acme:error:accountDoesNotExist", "urn:ietf:params:acme:error:unauthorized":
					_ = m.updateZotrusOrderStatus(order, model.ZotrusOrderFailed, "", problem.Error())
					return i18n.Wrap("service.zotrus.challenge_failed", challengeErr, "error", problem.Error())
				}
			}
			logger().Warn("零信挑战提交失败", "order_id", order.ID, "domain", challenge.Domain, "error", SafeError(challengeErr))
		}
	}
	return nil
}

func (m *Manager) downloadZotrusCertificate(client *zotrusacme.Client, order *model.ZotrusOrder, certURL string) (*ACMEResult, error) {
	result, err := m.downloadZotrusCertificateResult(client, order.Domains, order.KeyPEM, certURL)
	if err != nil {
		return nil, err
	}
	_ = m.updateZotrusOrderStatus(order, model.ZotrusOrderIssued, certURL, "")
	return result, nil
}

// downloadZotrusCertificateResult 下载并校验一张标准（ECC/RSA）终端证书。
// SM2 三证书流程会先用它取回 ECC 主证书，再下载两张 SM2 证书，最后统一落库。
func (m *Manager) downloadZotrusCertificateResult(client *zotrusacme.Client, domains []string, keyPEM, certURL string) (*ACMEResult, error) {
	certURL = strings.TrimSpace(certURL)
	if certURL == "" {
		return nil, i18n.E("service.zotrus.certificate_missing")
	}
	bundle, issuer, err := client.DownloadCertificate(certURL)
	if err != nil {
		return nil, i18n.Wrap("service.zotrus.certificate_download_failed", err, "error", err.Error())
	}
	leaf, err := pickLeaf(bundle, domains)
	if err != nil {
		return nil, err
	}
	fullchain, err := BuildFullchainPEM(leaf, bundle, issuer)
	if err != nil {
		return nil, i18n.Wrap("service.acme.chain_parse_failed", err, "error", err.Error())
	}
	issuerName := leaf.Issuer.CommonName
	if issuerName == "" && len(leaf.Issuer.Organization) > 0 {
		issuerName = leaf.Issuer.Organization[0]
	}
	result := &ACMEResult{
		CertPEM:      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})),
		KeyPEM:       keyPEM,
		FullchainPEM: fullchain,
		Issuer:       issuerName,
		Serial:       strings.ToUpper(leaf.SerialNumber.Text(16)),
		NotBefore:    leaf.NotBefore,
		NotAfter:     leaf.NotAfter,
	}
	if err := validateACMEResult(domains, result); err != nil {
		return nil, err
	}
	return result, nil
}

// zotrusChallengeForAuthz 把 ZoTrus authorization 转换成可自动写入的
// DNS 验证记录。协议细节由 zotrusacme 包负责，这里只保留任务层记录映射。
func (m *Manager) zotrusChallengeForAuthz(client *zotrusacme.Client, authzURL string, domains []string) (model.ZotrusChallenge, error) {
	authz, err := client.Authorization(authzURL)
	if err != nil {
		return model.ZotrusChallenge{}, i18n.Wrap("service.zotrus.authorization_get_failed", err, "error", err.Error())
	}
	domain := authz.Domain
	if domain == "" {
		return model.ZotrusChallenge{}, i18n.E("service.zotrus.authz_domain_missing")
	}
	if authz.Status == acme.StatusValid {
		// 零信可能复用此前已完成的授权；此时不需要用户再添加记录。
		return model.ZotrusChallenge{
			Domain:           domain,
			AuthorizationURL: authzURL,
			Status:           acme.StatusValid,
		}, nil
	}
	if !sameDomainSet([]string{domain}, domains) && !matchesRequestedDomain(domain, domains) {
		// authorization 的 identifier 一般是证书域名之一；这里只做告警级别校验，
		// 避免上游返回别名导致整个任务失败。
		logger().Warn("零信 authorization 域名不在请求列表中", "authz_domain", domain, "domains", strings.Join(domains, ","))
	}

	var selected *zotrusacme.Challenge
	for index := range authz.Challenges {
		if strings.EqualFold(authz.Challenges[index].Type, zotrusacme.ChallengeDNS01) {
			selected = &authz.Challenges[index]
			break
		}
	}
	if selected == nil {
		return model.ZotrusChallenge{}, i18n.E("service.zotrus.dns_challenge_missing", "domain", domain)
	}

	token, tokenPath, tokenType := selected.Token, selected.TokenPath, selected.TokenType
	status, message := selected.Status, selected.Error
	if strings.TrimSpace(token) == "" || strings.TrimSpace(tokenPath) == "" || strings.TrimSpace(tokenType) == "" {
		if resource, getErr := client.GetChallenge(selected.URL); getErr == nil {
			token, tokenPath, tokenType = mergeZotrusChallengeFields(token, tokenPath, tokenType, resource.Token, resource.TokenPath, resource.TokenType)
		} else {
			logger().Warn("零信 challenge 资源读取失败", "authz_url", authzURL, "challenge_url", selected.URL, "error", SafeError(getErr))
		}
	}
	if strings.TrimSpace(token) == "" {
		return model.ZotrusChallenge{}, i18n.E("service.zotrus.token_missing", "domain", domain)
	}
	if strings.TrimSpace(tokenType) == "" {
		// 旧订单可能缺少 tokenType。按 tokenPath 推断为 CNAME，并写回
		// 持久化字段，避免下次复用兼容性检查判为字段缺失。
		logger().Warn("零信挑战缺少 tokenType，按 tokenPath 推断为 CNAME", "domain", domain, "token_path", tokenPath)
		if strings.TrimSpace(tokenPath) != "" {
			tokenType = "CNAME"
		}
	}

	// 标准 dns-01 TXT 记录的值是 base64url(SHA256(keyAuthorization))。
	// CNAME 记录直接使用 token 作为目标，不需要 keyAuthorization。
	keyAuth := ""
	if strings.EqualFold(strings.TrimSpace(tokenType), "TXT") {
		keyAuth, err = client.KeyAuthorization(token)
		if err != nil {
			return model.ZotrusChallenge{}, i18n.Wrap("service.zotrus.challenge_failed", err, "error", err.Error())
		}
	}

	recordName, recordType, recordValue, err := zotrusChallengeRecord(domain, tokenPath, tokenType, token, keyAuth)
	if err != nil {
		return model.ZotrusChallenge{}, err
	}

	return model.ZotrusChallenge{
		Domain:           domain,
		AuthorizationURL: authzURL,
		ChallengeURL:     selected.URL,
		Token:            token,
		TokenPath:        tokenPath,
		TokenType:        tokenType,
		RecordName:       recordName,
		RecordType:       recordType,
		RecordValue:      recordValue,
		Status:           firstNonEmpty(status, acme.StatusPending),
		Error:            message,
	}, nil
}

func zotrusCSROptions(domains []string) certcrypto.CSROptions {
	if len(domains) == 0 {
		return certcrypto.CSROptions{}
	}
	commonName := ""
	if len(domains[0]) <= 64 {
		commonName = domains[0]
	}
	san := make([]string, 0, len(domains))
	if commonName != "" {
		san = append(san, commonName)
	}
	for _, domain := range domains {
		if commonName != "" && strings.EqualFold(domain, commonName) {
			continue
		}
		san = append(san, domain)
	}
	return certcrypto.CSROptions{Domain: commonName, SAN: san}
}

func zotrusDNSRecordName(domain, tokenPath string) (string, error) {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" {
		return "", i18n.E("service.zotrus.authz_domain_missing")
	}
	tokenPath = strings.TrimSpace(tokenPath)
	if tokenPath == "" {
		return "_acme-challenge." + domain, nil
	}
	if strings.Contains(tokenPath, "/") {
		return "", i18n.E("service.zotrus.token_path_invalid", "path", tokenPath)
	}
	full := strings.TrimSuffix(tokenPath, ".")
	label := strings.TrimPrefix(full, "_")
	lower := strings.ToLower(label)
	if lower == domain || strings.HasSuffix(lower, "."+domain) {
		return full, nil
	}
	return "_" + label + "." + domain, nil
}

// zotrusDNSRecordType 返回零信验证记录类型。
// 零信 DNS 规范只允许 TXT 或 CNAME：显式 tokenType 优先；部分旧订单缺少
// tokenType，此时 tokenPath 非空按 CNAME 处理，否则返回明确错误。
func zotrusDNSRecordType(value, tokenPath string) (string, error) {
	hasTokenPath := strings.TrimSpace(tokenPath) != ""
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "TXT":
		return "TXT", nil
	case "CNAME":
		return "CNAME", nil
	case "":
		if hasTokenPath {
			return "CNAME", nil
		}
		return "", i18n.E("service.zotrus.cname_required")
	default:
		return "", i18n.E("service.zotrus.record_type_invalid", "type", value)
	}
}

// zotrusChallengeRecord 按零信规则生成验证记录的名称、类型和值。
//   - TXT: 名称 `_<tokenPath>.<domain>`，值为 base64url(SHA256(keyAuthorization))；
//     tokenPath 为空直接报错。
//   - CNAME: tokenPath 作为记录名，token 作为目标，且 token 必须是合法主机名。
//
// keyAuth 由标准 ACME 客户端的 KeyAuthorization(token) 生成，仅 TXT 需要。
func zotrusChallengeRecord(domain, tokenPath, tokenType, token, keyAuth string) (string, string, string, error) {
	recordType, err := zotrusDNSRecordType(tokenType, tokenPath)
	if err != nil {
		return "", "", "", err
	}

	switch recordType {
	case "TXT":
		if strings.TrimSpace(tokenPath) == "" {
			return "", "", "", i18n.E("service.zotrus.token_path_invalid", "path", tokenPath)
		}
		if strings.TrimSpace(keyAuth) == "" {
			return "", "", "", i18n.E("service.zotrus.token_missing", "domain", domain)
		}
		recordName, err := zotrusDNSRecordName(domain, tokenPath)
		if err != nil {
			return "", "", "", err
		}
		digest := sha256.Sum256([]byte(keyAuth))
		return recordName, "TXT", base64.RawURLEncoding.EncodeToString(digest[:]), nil
	default:
		recordValue := strings.TrimSpace(token)
		if !zotrusCNAMEHostname(recordValue) {
			return "", "", "", i18n.E("service.zotrus.cname_required")
		}
		recordName, err := zotrusDNSRecordName(domain, tokenPath)
		if err != nil {
			return "", "", "", err
		}
		return recordName, "CNAME", recordValue, nil
	}
}

// zotrusCNAMEHostname 判断 token 是否可以安全地作为 CNAME 目标主机名。
// 只接受由标签组成的合法域名：至少两级、不含下划线或空格、每个标签
// 1-63 字符且不能以连字符开头/结尾，避免把标准 dns-01 的 TXT 值当主机名。
func zotrusCNAMEHostname(value string) bool {
	value = strings.TrimSuffix(strings.TrimSpace(value), ".")
	if value == "" || len(value) > 253 || net.ParseIP(value) != nil {
		return false
	}
	labels := strings.Split(value, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-':
			default:
				return false
			}
		}
	}
	return true
}

// mergeZotrusChallengeFields 合并 authorization 原文与 challenge 资源中的
// 零信扩展字段：已有非空值优先，challenge 资源只补充缺失值。
func mergeZotrusChallengeFields(authzToken, authzPath, authzType, challengeToken, challengePath, challengeType string) (token, tokenPath, tokenType string) {
	token = firstNonEmpty(authzToken, challengeToken)
	tokenPath = firstNonEmpty(authzPath, challengePath)
	tokenType = firstNonEmpty(authzType, challengeType)
	return token, tokenPath, tokenType
}

// validateZotrusChallenge 确认持久化挑战仍能构成可写入的 DNS 记录。
// 已 valid 的 authorization 没有 token/记录字段，直接跳过。
func validateZotrusChallenge(challenge model.ZotrusChallenge) error {
	if challenge.Status == acme.StatusValid {
		return nil
	}
	if !zotrusChallengeUsable(challenge) {
		return errZotrusOrderNeedsRebuild
	}
	return nil
}

// zotrusChallengeUsable 判断非 valid 挑战是否具备完整且自洽的记录信息。
// TXT 的哈希值无法在没有 keyAuth 的情况下重算，这里只校验其是否为
// 32 字节 SHA-256 的 base64url；记录名和 CNAME 目标必须与字段一致。
func zotrusChallengeUsable(challenge model.ZotrusChallenge) bool {
	if strings.TrimSpace(challenge.Domain) == "" {
		return false
	}
	if strings.TrimSpace(challenge.Token) == "" || strings.TrimSpace(challenge.TokenPath) == "" {
		return false
	}
	tokenType := strings.ToUpper(strings.TrimSpace(challenge.TokenType))
	recordType := strings.ToUpper(strings.TrimSpace(challenge.RecordType))
	if tokenType == "" || recordType == "" || tokenType != recordType {
		return false
	}
	if strings.TrimSpace(challenge.RecordName) == "" || strings.TrimSpace(challenge.RecordValue) == "" {
		return false
	}
	expectedName, err := zotrusDNSRecordName(challenge.Domain, challenge.TokenPath)
	if err != nil || !sameDNSName(expectedName, challenge.RecordName) {
		return false
	}
	switch tokenType {
	case "TXT":
		return zotrusTXTDigestValue(challenge.RecordValue)
	case "CNAME":
		return zotrusCNAMEHostname(challenge.Token) && sameDNSName(challenge.RecordValue, challenge.Token)
	default:
		return false
	}
}

// zotrusTXTDigestValue 校验 TXT 记录值是否为 32 字节 SHA-256 的 base64url。
func zotrusTXTDigestValue(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(value))
	return err == nil && len(decoded) == sha256.Size
}

// normalizeZotrusChallengeRecordTypes 校验并规范化持久化挑战的记录类型。
// 已 valid 的 authorization 跳过；TXT 必须是 TXT、CNAME 必须是 CNAME，
// 记录名/值与字段不一致时返回需要重建的错误，绝不凭猜测重算 TXT 哈希。
func normalizeZotrusChallengeRecordTypes(challenges []model.ZotrusChallenge) (bool, error) {
	changed := false
	for index := range challenges {
		challenge := &challenges[index]
		if challenge.Status == acme.StatusValid {
			continue
		}
		tokenType := strings.ToUpper(strings.TrimSpace(challenge.TokenType))
		recordType := strings.ToUpper(strings.TrimSpace(challenge.RecordType))
		if tokenType == "" || recordType == "" || tokenType != recordType {
			return false, errZotrusOrderNeedsRebuild
		}
		switch tokenType {
		case "TXT", "CNAME":
		default:
			return false, i18n.E("service.zotrus.record_type_invalid", "type", challenge.TokenType)
		}
		if challenge.TokenType != tokenType {
			challenge.TokenType = tokenType
			changed = true
		}
		if challenge.RecordType != recordType {
			challenge.RecordType = recordType
			changed = true
		}
		if !zotrusChallengeUsable(*challenge) {
			return false, errZotrusOrderNeedsRebuild
		}
	}
	return changed, nil
}

func zotrusProblemText(problem *acme.ProblemDetails) string {
	if problem == nil {
		return ""
	}
	if strings.TrimSpace(problem.Detail) != "" {
		return problem.Detail
	}
	return problem.Error()
}

func matchesRequestedDomain(domain string, domains []string) bool {
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	for _, item := range domains {
		if strings.EqualFold(strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(item), ".")), "*."), domain) {
			return true
		}
	}
	return false
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

// zotrusSummary 用于日志与错误信息，避免把完整挑战结构打进日志。
func zotrusSummary(order *model.ZotrusOrder) string {
	if order == nil {
		return ""
	}
	parts := make([]string, 0, len(order.Challenges))
	for _, challenge := range order.Challenges {
		parts = append(parts, fmt.Sprintf("%s %s %s", challenge.RecordName, challenge.RecordType, challenge.RecordValue))
	}
	return strings.Join(parts, "; ")
}
