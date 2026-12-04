package service

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"lactssl/internal/acme"
	acmeapi "lactssl/internal/acme/api"
	"lactssl/internal/certcrypto"
	"lactssl/internal/dnsprovider"
	"lactssl/internal/i18n"
	"lactssl/internal/model"
)

const (
	// 零信验证记录由服务端 tokenPath 决定，由 DNS 账户自动写入。
	zotrusPollInterval = 5 * time.Second
	zotrusPollTimeout  = 5 * time.Minute
	// 超过该时间的待验证订单视为已过期；重新运行任务会生成新订单。
	zotrusOrderMaxAge = 7 * 24 * time.Hour
	zotrusUserAgent   = "LACTSSL-Lite/1.0"
)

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

// ResetZotrusOrder 删除任务当前的零信订单，供“重新生成验证记录”使用。
// 删除前先清理订单写入的 DNS 记录，避免旧记录残留造成验证冲突。
func (m *Manager) ResetZotrusOrder(taskID int64) error {
	if taskID <= 0 {
		return i18n.E("task.error.not_found")
	}
	order, err := m.Store.GetZotrusOrderByTask(taskID)
	if err != nil {
		return err
	}
	if order != nil {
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

// createZotrusOrder 创建零信标准 ACME 订单，并提取每条 dns-01 挑战的
// tokenPath / tokenType。返回的订单已持久化，任务可以安全暂停。
func (m *Manager) createZotrusOrder(ctx context.Context, task *model.Task, ca CADef, domains []string, keyType certcrypto.KeyType, email, eabKid, eabHMAC string) (*model.ZotrusOrder, error) {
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

	// 同一任务重复运行时复用尚未过期的订单，避免不断产生 pending 订单。
	if existing, err := m.Store.GetZotrusOrderByTask(task.ID); err != nil {
		return nil, err
	} else if existing != nil {
		reusable := (existing.Status == model.ZotrusOrderPending || existing.Status == model.ZotrusOrderVerifying) &&
			time.Since(existing.CreatedAt) < zotrusOrderMaxAge &&
			sameDomainSet(existing.Domains, domains) &&
			existing.KeyType == string(keyType)
		if reusable {
			return existing, nil
		}
		// 旧订单不再复用：先清理它写入的验证记录，再删除订单。
		m.cleanupZotrusOrderDNSRecords(existing)
		if err := m.Store.DeleteZotrusOrder(existing.ID); err != nil {
			return nil, err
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

	core, transport, err := newZotrusCore(ctx, ca, keyType, user.key, user.reg.URI)
	if err != nil {
		return nil, err
	}

	// 零信通过 identifier.challengeType 扩展选择验证方式。只有显式要求
	// dns-01 时，服务端才会在 authorization 中返回 CNAME 专用的
	// tokenPath/tokenType；不传该字段时返回的是普通 dns-01 TXT 挑战。
	order, err := core.Orders.NewWithOptions(domains, &acmeapi.OrderOptions{ChallengeType: "dns-01"})
	if err != nil {
		return nil, i18n.Wrap("service.zotrus.order_create_failed", err, "error", err.Error())
	}
	orderURL := zotrusAbsoluteURL(core.GetDirectory().NewOrderURL, order.Location)
	if orderURL == "" {
		return nil, i18n.E("service.zotrus.order_url_missing")
	}

	finalizeURL := zotrusAbsoluteURL(orderURL, order.Finalize)
	if finalizeURL == "" {
		finalizeURL = strings.TrimRight(orderURL, "/") + "/finalize"
	}

	challenges := make([]model.ZotrusChallenge, 0, len(order.Authorizations))
	for _, rawAuthzURL := range order.Authorizations {
		authzURL := zotrusAbsoluteURL(orderURL, rawAuthzURL)
		challenge, err := m.zotrusChallengeForAuthz(core, transport, authzURL, domains)
		if err != nil {
			return nil, err
		}
		challenges = append(challenges, challenge)
	}
	if len(challenges) == 0 {
		return nil, i18n.E("service.zotrus.challenge_missing")
	}

	privateKey, err := certcrypto.GeneratePrivateKey(keyType)
	if err != nil {
		return nil, i18n.Wrap("service.zotrus.csr_failed", err, "error", err.Error())
	}
	csrDER, err := certcrypto.CreateCSR(privateKey, zotrusCSROptions(domains))
	if err != nil {
		return nil, i18n.Wrap("service.zotrus.csr_failed", err, "error", err.Error())
	}

	pending := &model.ZotrusOrder{
		TaskID:      task.ID,
		Domains:     append([]string(nil), domains...),
		KeyType:     string(keyType),
		OrderURL:    orderURL,
		AccountURI:  user.reg.URI,
		FinalizeURL: finalizeURL,
		KeyPEM:      string(certcrypto.PEMEncode(privateKey)),
		CSRDER:      base64.RawURLEncoding.EncodeToString(csrDER),
		Challenges:  challenges,
		Status:      model.ZotrusOrderPending,
	}
	if err := m.Store.CreateZotrusOrder(pending); err != nil {
		return nil, i18n.Wrap("service.zotrus.order_save_failed", err, "error", err.Error())
	}
	logger().Info("零信订单已创建", "task_id", task.ID, "order_id", pending.ID, "order_url", orderURL, "challenges", len(challenges))
	return pending, nil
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
		return cleanup, false, nil
	}
	enabled = true

	// 零信带 tokenPath 的验证记录明确使用 CNAME。旧版本把这类记录保存成
	// TXT，重新运行任务时会复用旧订单；这里在写入前修正，避免继续写 TXT。
	if changed, normalizeErr := normalizeZotrusChallengeRecordTypes(order.Challenges); normalizeErr != nil {
		return cleanup, enabled, normalizeErr
	} else if changed {
		if updateErr := m.Store.UpdateZotrusOrderChallenges(order.ID, order.Challenges, order.Status, order.Error); updateErr != nil {
			logger().Warn("零信验证记录类型持久化失败", "task_id", task.ID, "order_id", order.ID, "error", SafeError(updateErr))
		}
	}
	// 归一化后仍拿不到可用 CNAME 信息的历史订单（例如只有 TXT 值）直接失败，
	// 不再按旧逻辑静默写入 TXT。
	for index := range order.Challenges {
		challenge := &order.Challenges[index]
		if strings.TrimSpace(challenge.RecordName) == "" {
			continue
		}
		if cnameErr := validateZotrusCNAMEChallenge(*challenge); cnameErr != nil {
			logger().Warn("零信历史订单缺少可用的 CNAME 验证信息", "task_id", task.ID, "order_id", order.ID, "domain", challenge.Domain, "token_type", challenge.TokenType, "token_path", challenge.TokenPath)
			return cleanup, enabled, cnameErr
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
		logger().Warn("零信 DNS 记录自动写入失败", "task_id", task.ID, "error", SafeError(err))
		return func() {}, i18n.Wrap("service.zotrus.auto_dns_unsupported", err, "error", err.Error())
	}
	if !enabled {
		cleanup()
		return func() {}, i18n.E("service.zotrus.dns_required")
	}
	return cleanup, nil
}

// waitZotrusRecords 在自动写入后等待 CNAME 记录在本地解析器中可见。
// 零信的验证窗口较短，先等待传播可以减少刚写完就提交导致的失败。
func (m *Manager) waitZotrusRecords(ctx context.Context, order *model.ZotrusOrder) {
	if order == nil {
		return
	}
	deadline := time.Now().Add(90 * time.Second)
	for _, challenge := range order.Challenges {
		recordType := strings.ToUpper(strings.TrimSpace(challenge.RecordType))
		if recordType != "CNAME" {
			continue
		}
		name := strings.TrimSuffix(strings.TrimSpace(challenge.RecordName), ".")
		if name == "" || challenge.RecordValue == "" {
			continue
		}
		for {
			target, err := net.DefaultResolver.LookupCNAME(ctx, name)
			if err == nil && sameDNSName(target, challenge.RecordValue) {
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

// completeZotrusOrder 在 DNS 记录自动写入后继续订单：
// 提交挑战、等待订单进入 ready/valid、finalize 并下载证书。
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
	user, err := m.loadACMEUser(ca.Value, email)
	if err != nil {
		return nil, err
	}
	accountURI := strings.TrimSpace(order.AccountURI)
	if accountURI == "" {
		return nil, i18n.E("service.zotrus.account_missing")
	}

	core, _, err := newZotrusCore(ctx, ca, keyType, user.key, accountURI)
	if err != nil {
		return nil, err
	}

	if err := m.Store.UpdateZotrusOrderStatus(order.ID, model.ZotrusOrderVerifying, order.CertificateURL, ""); err != nil {
		return nil, err
	}

	// 提交尚未完成的挑战。重复提交可能返回 authorization must be pending，
	// 这类错误不阻断后续轮询，真正的结论以订单状态为准。
	if err := m.submitZotrusChallenges(core, order); err != nil {
		return nil, err
	}

	csrDER, err := base64.RawURLEncoding.DecodeString(order.CSRDER)
	if err != nil || len(csrDER) == 0 {
		return nil, i18n.E("service.zotrus.csr_invalid")
	}

	deadline := time.Now().Add(zotrusPollTimeout)
	var (
		finalized      bool
		lastFinalizeAt time.Time
		lastStatus     string
	)
	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}

		current, err := core.Orders.Get(order.OrderURL)
		if err != nil {
			return nil, i18n.Wrap("service.zotrus.order_poll_failed", err, "error", err.Error())
		}
		if current.Status != lastStatus {
			lastStatus = current.Status
			logger().Info("零信订单状态变化", "order_id", order.ID, "status", current.Status)
		}

		switch current.Status {
		case acme.StatusValid:
			certURL := strings.TrimSpace(current.Certificate)
			if certURL == "" {
				certURL = strings.TrimSpace(order.CertificateURL)
			}
			return m.downloadZotrusCertificate(core, order, certURL)
		case acme.StatusInvalid:
			message := zotrusProblemText(current.Error)
			if message == "" {
				message = current.Status
			}
			_ = m.Store.UpdateZotrusOrderStatus(order.ID, model.ZotrusOrderFailed, "", message)
			return nil, i18n.E("service.zotrus.order_invalid", "error", message)
		case acme.StatusReady:
			if !finalized && time.Since(lastFinalizeAt) >= 15*time.Second {
				lastFinalizeAt = time.Now()
				if err := m.finalizeZotrusOrder(core, order, csrDER); err != nil {
					if !errors.Is(err, errZotrusOrderNotReady) {
						return nil, err
					}
					logger().Warn("零信订单尚未就绪，稍后重试 finalize", "order_id", order.ID)
				} else {
					finalized = true
				}
			}
		case acme.StatusPending:
			allValid, authzErr := m.refreshZotrusAuthorizations(core, order)
			if authzErr != nil {
				return nil, authzErr
			}
			if allValid && !finalized && time.Since(lastFinalizeAt) >= 15*time.Second {
				lastFinalizeAt = time.Now()
				if err := m.finalizeZotrusOrder(core, order, csrDER); err != nil {
					if !errors.Is(err, errZotrusOrderNotReady) {
						return nil, err
					}
					logger().Warn("零信订单尚未就绪，稍后重试 finalize", "order_id", order.ID)
				} else {
					finalized = true
				}
			}
		case acme.StatusProcessing:
			// 正在验证或签发，继续轮询。
		default:
			return nil, i18n.E("service.zotrus.order_status_unexpected", "status", current.Status)
		}

		if time.Now().After(deadline) {
			_ = m.Store.UpdateZotrusOrderChallenges(order.ID, order.Challenges, model.ZotrusOrderPending, "")
			return nil, &ZotrusStillPendingError{OrderID: order.ID}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(zotrusPollInterval):
		}
	}
}

var errZotrusOrderNotReady = errors.New("zotrus order is not ready")

// submitZotrusChallenges 提交订单中尚未完成的 dns-01 挑战。
// 重复提交可能返回 authorization must be pending，这类错误只记录告警，
// 真正的结论仍以订单/授权状态为准。
func (m *Manager) submitZotrusChallenges(core *acmeapi.Core, order *model.ZotrusOrder) error {
	for index := range order.Challenges {
		challenge := &order.Challenges[index]
		if challenge.Status == acme.StatusValid || strings.TrimSpace(challenge.ChallengeURL) == "" {
			continue
		}
		if _, challengeErr := core.Challenges.New(challenge.ChallengeURL); challengeErr != nil {
			var problem *acme.ProblemDetails
			if errors.As(challengeErr, &problem) {
				switch problem.Type {
				case "urn:ietf:params:acme:error:accountDoesNotExist", "urn:ietf:params:acme:error:unauthorized":
					_ = m.Store.UpdateZotrusOrderStatus(order.ID, model.ZotrusOrderFailed, "", problem.Error())
					return i18n.Wrap("service.zotrus.challenge_failed", challengeErr, "error", problem.Error())
				}
			}
			logger().Warn("零信挑战提交失败", "order_id", order.ID, "domain", challenge.Domain, "error", SafeError(challengeErr))
		}
	}
	return nil
}

func (m *Manager) finalizeZotrusOrder(core *acmeapi.Core, order *model.ZotrusOrder, csrDER []byte) error {
	finalizeURL := strings.TrimSpace(order.FinalizeURL)
	if finalizeURL == "" {
		return i18n.E("service.zotrus.finalize_missing")
	}
	_, err := core.Orders.UpdateForCSR(finalizeURL, csrDER)
	if err == nil {
		return nil
	}
	var problem *acme.ProblemDetails
	if errors.As(err, &problem) {
		if strings.Contains(strings.ToLower(problem.Type), "ordernotready") ||
			strings.Contains(strings.ToLower(problem.Detail), "not ready") {
			return errZotrusOrderNotReady
		}
	}
	return i18n.Wrap("service.zotrus.finalize_failed", err, "error", err.Error())
}

// refreshZotrusAuthorizations 检查 authorization 状态；零信的授权状态可能
// 不按 RFC 更新，因此这里只把 valid 视为“可尝试 finalize”，不把 pending 当失败。
func (m *Manager) refreshZotrusAuthorizations(core *acmeapi.Core, order *model.ZotrusOrder) (bool, error) {
	allValid := true
	for index := range order.Challenges {
		challenge := &order.Challenges[index]
		if challenge.Status == acme.StatusValid {
			continue
		}
		if strings.TrimSpace(challenge.AuthorizationURL) == "" {
			allValid = false
			continue
		}
		authz, err := core.Authorizations.Get(challenge.AuthorizationURL)
		if err != nil {
			allValid = false
			continue
		}
		switch authz.Status {
		case acme.StatusValid:
			challenge.Status = acme.StatusValid
		case acme.StatusInvalid, acme.StatusDeactivated, acme.StatusExpired, acme.StatusRevoked:
			message := ""
			for _, item := range authz.Challenges {
				if item.Status == acme.StatusInvalid && item.Error != nil {
					message = zotrusProblemText(item.Error)
					break
				}
			}
			if message == "" {
				message = authz.Status
			}
			challenge.Status = acme.StatusInvalid
			challenge.Error = message
			_ = m.Store.UpdateZotrusOrderChallenges(order.ID, order.Challenges, model.ZotrusOrderFailed, message)
			return false, i18n.E("service.zotrus.authorization_invalid", "domain", challenge.Domain, "error", message)
		default:
			allValid = false
		}
	}
	_ = m.Store.UpdateZotrusOrderChallenges(order.ID, order.Challenges, model.ZotrusOrderVerifying, "")
	return allValid, nil
}

func (m *Manager) downloadZotrusCertificate(core *acmeapi.Core, order *model.ZotrusOrder, certURL string) (*ACMEResult, error) {
	result, err := m.downloadZotrusCertificateResult(core, order.OrderURL, order.Domains, order.KeyPEM, certURL)
	if err != nil {
		return nil, err
	}
	_ = m.Store.UpdateZotrusOrderStatus(order.ID, model.ZotrusOrderIssued, certURL, "")
	return result, nil
}

// downloadZotrusCertificateResult 下载并校验一张标准（ECC/RSA）终端证书。
// SM2 三证书流程会先用它取回 ECC 主证书，再下载两张 SM2 证书，最后统一落库。
func (m *Manager) downloadZotrusCertificateResult(core *acmeapi.Core, orderURL string, domains []string, keyPEM, certURL string) (*ACMEResult, error) {
	certURL = zotrusAbsoluteURL(orderURL, certURL)
	if certURL == "" {
		return nil, i18n.E("service.zotrus.certificate_missing")
	}
	bundle, issuer, err := core.Certificates.Get(certURL, true)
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

// zotrusChallengeForAuthz 从 authorization 原文中读取标准 ACME 客户端不认识的
// tokenPath / tokenType，并转换成用户可添加的 DNS 记录。
func (m *Manager) zotrusChallengeForAuthz(core *acmeapi.Core, transport *upLinkTransport, authzURL string, domains []string) (model.ZotrusChallenge, error) {
	authz, err := core.Authorizations.Get(authzURL)
	if err != nil {
		return model.ZotrusChallenge{}, i18n.Wrap("service.zotrus.authorization_get_failed", err, "error", err.Error())
	}

	domain := strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(authz.Identifier.Value), ".")), "*.")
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

	challengeType := ""
	challengeURL := ""
	token := ""
	tokenPath := ""
	tokenType := ""
	status := ""
	message := ""
	raw := transport.AuthorizationPayload(authzURL)
	if len(raw) > 0 {
		if payload, ok := parseZotrusAuthorization(raw); ok {
			if value := strings.TrimPrefix(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(payload.Identifier.Value), ".")), "*."); value != "" {
				domain = value
			}
			for _, item := range payload.Challenges {
				if !strings.EqualFold(item.Type, "dns-01") {
					continue
				}
				challengeType = item.Type
				challengeURL = item.URL
				token = item.Token
				tokenPath = item.TokenPath
				tokenType = item.TokenType
				status = item.Status
				message = zotrusProblemText(item.Error)
				break
			}
		}
	}
	if challengeType == "" {
		for _, item := range authz.Challenges {
			if !strings.EqualFold(item.Type, "dns-01") {
				continue
			}
			challengeType = item.Type
			challengeURL = item.URL
			token = item.Token
			status = item.Status
			break
		}
	}
	if challengeType == "" {
		return model.ZotrusChallenge{}, i18n.E("service.zotrus.dns_challenge_missing", "domain", domain)
	}
	challengeURL = zotrusAbsoluteURL(authzURL, challengeURL)

	// authorization 原文里的字段可能不完整：零信有时只返回 token，有时 token
	// 为空。这里记录两个来源的原始值，并在缺失时从 challenge 资源补全。
	authzToken, authzTokenPath, authzTokenType := token, tokenPath, tokenType
	challengeToken := ""
	challengeTokenPath := ""
	challengeTokenType := ""
	challengeJSON := ""
	challengeError := ""
	if strings.TrimSpace(token) == "" || strings.TrimSpace(tokenPath) == "" {
		if resource, getErr := core.Challenges.Get(challengeURL); getErr != nil {
			challengeError = getErr.Error()
			logger().Warn("零信 challenge 资源读取失败", "authz_url", authzURL, "challenge_url", challengeURL, "error", SafeError(getErr))
		} else {
			challengeToken = resource.Token
			challengeTokenPath = resource.TokenPath
			challengeTokenType = resource.TokenType
			if encoded, marshalErr := json.Marshal(resource); marshalErr == nil {
				challengeJSON = string(encoded)
			}
		}
	}
	token, tokenPath, tokenType = mergeZotrusChallengeFields(authzToken, authzTokenPath, authzTokenType, challengeToken, challengeTokenPath, challengeTokenType)

	if strings.TrimSpace(token) == "" {
		logZotrusChallengeFailure(authzURL, challengeURL, authzToken, authzTokenPath, authzTokenType, challengeToken, challengeTokenPath, challengeTokenType, challengeError, raw, challengeJSON)
		return model.ZotrusChallenge{}, i18n.E("service.zotrus.token_missing", "domain", domain)
	}

	recordName, recordType, recordValue, err := zotrusChallengeRecord(domain, tokenPath, tokenType, token)
	if err != nil {
		var keyed *i18n.Error
		if errors.As(err, &keyed) && keyed.Key == "service.zotrus.cname_required" {
			logZotrusChallengeFailure(authzURL, challengeURL, authzToken, authzTokenPath, authzTokenType, challengeToken, challengeTokenPath, challengeTokenType, challengeError, raw, challengeJSON)
		}
		return model.ZotrusChallenge{}, err
	}

	return model.ZotrusChallenge{
		Domain:           domain,
		AuthorizationURL: authzURL,
		ChallengeURL:     challengeURL,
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

type zotrusAuthorizationPayload struct {
	Status     string `json:"status"`
	Identifier struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"identifier"`
	Challenges []struct {
		Type      string               `json:"type"`
		URL       string               `json:"url"`
		Status    string               `json:"status"`
		Token     string               `json:"token"`
		TokenPath string               `json:"tokenPath"`
		TokenType string               `json:"tokenType"`
		Error     *acme.ProblemDetails `json:"error,omitempty"`
	} `json:"challenges"`
}

func zotrusAbsoluteURL(base, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	parsed, err := url.Parse(ref)
	if err != nil {
		return ref
	}
	if parsed.IsAbs() {
		return ref
	}
	baseURL, err := url.Parse(strings.TrimSpace(base))
	if err != nil || baseURL == nil {
		return ref
	}
	return baseURL.ResolveReference(parsed).String()
}

func parseZotrusAuthorization(raw []byte) (zotrusAuthorizationPayload, bool) {
	var payload zotrusAuthorizationPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return zotrusAuthorizationPayload{}, false
	}
	if len(payload.Challenges) == 0 {
		return zotrusAuthorizationPayload{}, false
	}
	return payload, true
}

func newZotrusCore(ctx context.Context, ca CADef, keyType certcrypto.KeyType, accountKey crypto.PrivateKey, accountURI string) (*acmeapi.Core, *upLinkTransport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	httpClient, transport := newACMECompatibilityClient(&http.Client{Timeout: 60 * time.Second})
	core, err := acmeapi.NewWithContext(ctx, httpClient, zotrusUserAgent, caDirectoryURL(ca, keyType), strings.TrimSpace(accountURI), accountKey)
	if err != nil {
		return nil, nil, i18n.Wrap("service.zotrus.client_init_failed", err, "error", err.Error())
	}
	return core, transport, nil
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
// 零信只使用 CNAME 验证记录：tokenPath 非空，或服务端显式声明 tokenType=CNAME
// 时都返回 CNAME。部分旧订单会缺少 tokenType，因此 tokenType 为空但有
// tokenPath 时同样按 CNAME 处理；无法提供 CNAME 信息时返回明确错误，绝不写 TXT。
func zotrusDNSRecordType(value, tokenPath string) (string, error) {
	hasTokenPath := strings.TrimSpace(tokenPath) != ""
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "CNAME":
		return "CNAME", nil
	case "", "TXT":
		if hasTokenPath {
			return "CNAME", nil
		}
		return "", i18n.E("service.zotrus.cname_required")
	default:
		return "", i18n.E("service.zotrus.record_type_invalid", "type", value)
	}
}

// zotrusChallengeRecord 按零信规则生成 CNAME 验证记录的名称、类型和值。
// tokenPath 非空时记录值为 token；没有 tokenPath 时只有服务端显式声明
// tokenType=CNAME 且 token 本身是主机名，才把 token 直接作为 CNAME 目标。
func zotrusChallengeRecord(domain, tokenPath, tokenType, token string) (string, string, string, error) {
	recordName, err := zotrusDNSRecordName(domain, tokenPath)
	if err != nil {
		return "", "", "", err
	}
	recordType, err := zotrusDNSRecordType(tokenType, tokenPath)
	if err != nil {
		return "", "", "", err
	}
	recordValue := strings.TrimSpace(token)
	if strings.TrimSpace(tokenPath) == "" && !zotrusCNAMEHostname(recordValue) {
		return "", "", "", i18n.E("service.zotrus.cname_required")
	}
	return recordName, recordType, recordValue, nil
}

// zotrusCNAMEHostname 判断 token 是否可以直接作为 CNAME 目标主机名。
// 零信在 tokenType=CNAME 时可能把目标放在 token 中；这里只接受由字母、
// 数字、点和连字符组成且包含点的值，避免把标准 dns-01 的 TXT 值当主机名。
func zotrusCNAMEHostname(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" || !strings.Contains(value, ".") || strings.Contains(value, "_") {
		return false
	}
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-':
		default:
			return false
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

// logZotrusChallengeFailure 输出零信挑战字段缺失时的诊断信息。
// authorization 原始 JSON 与 challenge 资源 JSON 都截断到 2048 字节，
// 不包含账户私钥等敏感信息。
func logZotrusChallengeFailure(authzURL, challengeURL string, authzToken, authzTokenPath, authzTokenType, challengeToken, challengeTokenPath, challengeTokenType, challengeError string, authzRaw []byte, challengeJSON string) {
	logger().Warn("零信验证挑战字段缺失",
		"authz_url", authzURL,
		"challenge_url", challengeURL,
		"authz_token", authzToken,
		"authz_token_path", authzTokenPath,
		"authz_token_type", authzTokenType,
		"challenge_token", challengeToken,
		"challenge_token_path", challengeTokenPath,
		"challenge_token_type", challengeTokenType,
		"challenge_error", challengeError,
		"authorization", truncateZotrusJSON(authzRaw, 2048),
		"challenge", truncateZotrusJSON([]byte(challengeJSON), 2048),
	)
}

// truncateZotrusJSON 按字节截断响应原文，避免日志被超长 JSON 淹没。
func truncateZotrusJSON(raw []byte, limit int) string {
	if limit <= 0 || len(raw) <= limit {
		return string(raw)
	}
	return string(raw[:limit])
}

// validateZotrusCNAMEChallenge 确认持久化挑战仍能构成 CNAME 记录。
// tokenPath 非空即可；否则必须是显式 CNAME 且 token 为主机名。
func validateZotrusCNAMEChallenge(challenge model.ZotrusChallenge) error {
	if strings.TrimSpace(challenge.TokenPath) != "" {
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(challenge.TokenType), "CNAME") && zotrusCNAMEHostname(challenge.Token) {
		return nil
	}
	return i18n.E("service.zotrus.cname_required")
}

// normalizeZotrusChallengeRecordTypes 把历史订单中误存为 TXT 的零信验证记录
// 修正为 CNAME。只向上修正，不覆盖已经保存的 CNAME。
func normalizeZotrusChallengeRecordTypes(challenges []model.ZotrusChallenge) (bool, error) {
	changed := false
	for index := range challenges {
		challenge := &challenges[index]
		recordType, err := zotrusDNSRecordType(challenge.TokenType, challenge.TokenPath)
		if err != nil {
			return false, err
		}
		if recordType != "CNAME" || strings.EqualFold(strings.TrimSpace(challenge.RecordType), "CNAME") {
			continue
		}
		challenge.RecordType = recordType
		changed = true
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
