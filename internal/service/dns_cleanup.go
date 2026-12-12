package service

import (
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	dnsprovider "lactssl/internal/acme/client"
	"lactssl/internal/i18n"
	"lactssl/internal/model"
)

// DNS 清理任务的调度参数。
const (
	// 单条记录最多尝试清理次数；达到上限后删除记录并记录错误日志。
	dnsCleanupMaxAttempts = 12
	// 每轮最多处理的记录数，避免单次调度占用过久。
	dnsCleanupBatchSize = 100
	// 失败重试的指数退避基数，按 attempts 次方增长，最长不超过 6 小时。
	dnsCleanupBackoffBase = time.Minute
	dnsCleanupBackoffMax  = 6 * time.Hour
)

// dnsCleanupBackoff 返回第 attempts 次失败后的重试间隔。
// attempts 从 1 开始，指数增长并封顶 6 小时。
func dnsCleanupBackoff(attempts int) time.Duration {
	if attempts < 1 {
		attempts = 1
	}
	if attempts > 20 {
		return dnsCleanupBackoffMax
	}
	delay := dnsCleanupBackoffBase << (attempts - 1)
	if delay <= 0 || delay > dnsCleanupBackoffMax {
		return dnsCleanupBackoffMax
	}
	return delay
}

// normalizeDNSCleanupRecordType 把记录类型归一化为大写；空类型按 TXT 处理。
func normalizeDNSCleanupRecordType(value string) string {
	recordType := strings.ToUpper(strings.TrimSpace(value))
	if recordType == "" {
		return "TXT"
	}
	return recordType
}

// dnsCleanupKey 与存储层唯一索引保持一致，用于判断记录是否已跟踪。
func dnsCleanupKey(taskID, orderID int64, name, recordType, value string) string {
	return strings.Join([]string{
		strconv.FormatInt(taskID, 10),
		strconv.FormatInt(orderID, 10),
		normalizeRecordName(name),
		normalizeDNSCleanupRecordType(recordType),
		strings.TrimSpace(value),
	}, "\x00")
}

// trackDNSPresentedRecord 在记录写入前登记为 active。
// 使用 Upsert 兼容重复写入（例如同一订单重试）而不产生重复行。
func (m *Manager) trackDNSPresentedRecord(taskID, orderID int64, accountID int64, record dnsprovider.Record, reason string) {
	if m == nil || m.Store == nil {
		return
	}
	name := strings.TrimSpace(record.Name)
	if name == "" {
		return
	}
	cleanup := &model.DNSCleanupRecord{
		TaskID:        taskID,
		ZotrusOrderID: orderID,
		DNSAccountID:  accountID,
		Domain:        strings.TrimSpace(record.Domain),
		Name:          name,
		RecordType:    normalizeDNSCleanupRecordType(record.Type),
		Value:         strings.TrimSpace(record.Value),
		Zone:          strings.TrimSpace(record.Zone),
		RelativeName:  strings.TrimSpace(record.RelativeName),
		TTL:           record.TTL,
		Token:         record.Token,
		KeyAuth:       record.KeyAuth,
		Reason:        reason,
		State:         model.DNSCleanupStateActive,
	}
	if err := m.Store.UpsertDNSCleanupRecord(cleanup); err != nil {
		logger().Warn("DNS 清理记录保存失败",
			"task_id", taskID, "order_id", orderID, "name", name,
			"type", cleanup.RecordType, "error", SafeError(err))
	}
}

// trackDNSCleanedRecord 在记录清理成功后删除跟踪行。
func (m *Manager) trackDNSCleanedRecord(taskID, orderID int64, record dnsprovider.Record) {
	if m == nil || m.Store == nil {
		return
	}
	name := strings.TrimSpace(record.Name)
	if name == "" {
		return
	}
	if err := m.Store.DeleteDNSCleanupRecord(taskID, orderID, name,
		normalizeDNSCleanupRecordType(record.Type), record.Value); err != nil {
		logger().Warn("DNS 清理记录删除失败",
			"task_id", taskID, "order_id", orderID, "name", name,
			"type", normalizeDNSCleanupRecordType(record.Type), "error", SafeError(err))
	}
}

// trackDNSCleanupFailure 在记录清理失败后把跟踪行标记为 pending 并安排重试。
func (m *Manager) trackDNSCleanupFailure(taskID, orderID int64, record dnsprovider.Record, err error) {
	if m == nil || m.Store == nil || err == nil {
		return
	}
	name := strings.TrimSpace(record.Name)
	if name == "" {
		return
	}
	recordType := normalizeDNSCleanupRecordType(record.Type)
	next := time.Now().UTC().Add(dnsCleanupBackoff(1))
	if storeErr := m.Store.MarkDNSCleanupRecordPendingByKey(taskID, orderID, name,
		recordType, record.Value, err.Error(), next); storeErr != nil {
		// 没有跟踪行说明该记录从未登记（例如旧版本遗留记录），无需重试。
		if !errors.Is(storeErr, sql.ErrNoRows) {
			logger().Warn("DNS 清理失败状态保存失败",
				"task_id", taskID, "order_id", orderID, "name", name,
				"type", recordType, "error", SafeError(storeErr))
		}
	}
	logger().Warn("DNS 记录清理失败",
		"task_id", taskID, "order_id", orderID, "name", name,
		"type", recordType, "error", SafeError(err))
}

// resolveDNSCleanupAccount 解析清理记录使用的 DNS 账户。
// 优先使用登记时的账户；旧记录或订单记录则按任务路由、域名绑定重新解析。
func (m *Manager) resolveDNSCleanupAccount(cleanup *model.DNSCleanupRecord) (int64, error) {
	if cleanup.DNSAccountID > 0 {
		return cleanup.DNSAccountID, nil
	}
	domain := canonicalCertificateDomain(cleanup.Domain)
	if domain == "" {
		domain = canonicalCertificateDomain(cleanup.Name)
	}
	if domain == "" {
		return 0, i18n.E("service.acme.dns_route_not_found", "domain", cleanup.Name)
	}
	if cleanup.TaskID > 0 {
		if task, err := m.Store.GetTask(cleanup.TaskID); err == nil && task != nil {
			if routes, routeErr := m.resolveTaskDNSRoutes(task, model.PipelineConfig{}, []string{domain}); routeErr == nil {
				for _, route := range routes {
					if route.DNSAccountID > 0 {
						return route.DNSAccountID, nil
					}
				}
			}
		}
	}
	// 任务已删除或快照缺失时，回退到当前域名绑定。
	bindings, err := m.Store.ListEnabledDNSZoneBindings()
	if err != nil {
		return 0, err
	}
	routes, err := ResolveDNSRoutesForDomains([]string{domain}, bindings)
	if err != nil {
		return 0, err
	}
	for _, route := range routes {
		if route.DNSAccountID > 0 {
			return route.DNSAccountID, nil
		}
	}
	return 0, i18n.E("service.acme.dns_route_not_found", "domain", domain)
}

// cleanupDNSCleanupRecordLocked 在已持有账户锁的情况下执行实际清理。
func (m *Manager) cleanupDNSCleanupRecordLocked(cleanup *model.DNSCleanupRecord, accountID int64) error {
	account, err := m.Store.GetDNSAccount(accountID)
	if err != nil || account == nil {
		return i18n.E("service.acme.dns_account_not_found", "id", accountID)
	}
	provider, undo, err := newDNSProvider(account.Provider, account.Config)
	if err != nil {
		return err
	}
	defer undo()

	record := dnsprovider.Record{
		Domain:       cleanup.Domain,
		Name:         cleanup.Name,
		Type:         normalizeDNSCleanupRecordType(cleanup.RecordType),
		Value:        cleanup.Value,
		Zone:         cleanup.Zone,
		RelativeName: cleanup.RelativeName,
		TTL:          cleanup.TTL,
		Token:        cleanup.Token,
		KeyAuth:      cleanup.KeyAuth,
	}
	if writer, ok := provider.(dnsprovider.RecordWriter); ok {
		return writer.CleanUpRecord(record)
	}
	// 旧 Provider 只支持标准 DNS-01 TXT 记录，与 routedDNSProvider 的判定保持一致。
	if strings.EqualFold(record.Type, "CNAME") {
		return dnsprovider.ErrCNAMENotSupported
	}
	if !isStandardDNS01Record(record) {
		return dnsprovider.ErrRecordUnsupported
	}
	return provider.CleanUp(record.Domain, record.Token, record.KeyAuth)
}

// deleteDNSCleanupRecordRow 按主键删除跟踪行；主键缺失时退回复合键。
func (m *Manager) deleteDNSCleanupRecordRow(cleanup *model.DNSCleanupRecord) error {
	if cleanup == nil {
		return nil
	}
	if cleanup.ID > 0 {
		return m.Store.DeleteDNSCleanupRecordByID(cleanup.ID)
	}
	return m.Store.DeleteDNSCleanupRecord(cleanup.TaskID, cleanup.ZotrusOrderID,
		cleanup.Name, cleanup.RecordType, cleanup.Value)
}

// attemptDNSCleanup 执行一次清理并更新重试状态。
// 成功删除跟踪行；失败按指数退避重试，达到上限后删除并记录错误。
func (m *Manager) attemptDNSCleanup(cleanup *model.DNSCleanupRecord, now time.Time) {
	if m == nil || m.Store == nil || cleanup == nil {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var (
		err     error
		skipped bool
	)
	func() {
		accountID, resolveErr := m.resolveDNSCleanupAccount(cleanup)
		if resolveErr != nil {
			err = resolveErr
			return
		}
		unlock := m.dnsLocks.Lock(strconv.FormatInt(accountID, 10))
		defer unlock()
		// 在账户锁内重新读取状态：新一次签发/重试可能已把同一记录转回
		// active，此时不能删除仍在使用的 DNS 记录。
		if cleanup.ID > 0 {
			fresh, getErr := m.Store.GetDNSCleanupRecordByID(cleanup.ID)
			if errors.Is(getErr, sql.ErrNoRows) {
				skipped = true
				return
			}
			if getErr != nil {
				logger().Warn("读取 DNS 清理记录失败",
					"id", cleanup.ID, "error", SafeError(getErr))
				skipped = true
				return
			}
			if fresh.State != model.DNSCleanupStatePending {
				skipped = true
				return
			}
			cleanup = fresh
		}
		err = m.cleanupDNSCleanupRecordLocked(cleanup, accountID)
	}()
	if skipped {
		return
	}
	if err == nil {
		if deleteErr := m.deleteDNSCleanupRecordRow(cleanup); deleteErr != nil {
			logger().Warn("DNS 清理记录删除失败",
				"task_id", cleanup.TaskID, "order_id", cleanup.ZotrusOrderID,
				"name", cleanup.Name, "type", cleanup.RecordType, "error", SafeError(deleteErr))
			return
		}
		logger().Info("DNS 清理记录已删除",
			"task_id", cleanup.TaskID, "order_id", cleanup.ZotrusOrderID,
			"name", cleanup.Name, "type", cleanup.RecordType)
		return
	}

	attempts := cleanup.Attempts + 1
	if attempts >= dnsCleanupMaxAttempts {
		if deleteErr := m.deleteDNSCleanupRecordRow(cleanup); deleteErr != nil {
			logger().Error("DNS 清理记录达到最大重试次数且删除失败",
				"task_id", cleanup.TaskID, "order_id", cleanup.ZotrusOrderID,
				"name", cleanup.Name, "type", cleanup.RecordType, "error", SafeError(deleteErr))
			return
		}
		logger().Error("DNS 清理记录达到最大重试次数，放弃重试",
			"task_id", cleanup.TaskID, "order_id", cleanup.ZotrusOrderID,
			"name", cleanup.Name, "type", cleanup.RecordType,
			"attempts", attempts, "error", SafeError(err))
		return
	}
	next := now.Add(dnsCleanupBackoff(attempts))
	if markErr := m.Store.MarkDNSCleanupRecordPending(cleanup.ID, err.Error(), next); markErr != nil {
		// 行已被并发删除时无需重试。
		if errors.Is(markErr, sql.ErrNoRows) {
			return
		}
		logger().Warn("DNS 清理失败状态保存失败",
			"task_id", cleanup.TaskID, "order_id", cleanup.ZotrusOrderID,
			"name", cleanup.Name, "type", cleanup.RecordType, "error", SafeError(markErr))
		return
	}
	logger().Warn("DNS 清理失败，稍后重试",
		"task_id", cleanup.TaskID, "order_id", cleanup.ZotrusOrderID,
		"name", cleanup.Name, "type", cleanup.RecordType,
		"attempts", attempts, "next_attempt_at", next, "error", SafeError(err))
}

// markTaskDNSCleanupPending 把任务下所有 active 记录转为 pending。
func (m *Manager) markTaskDNSCleanupPending(taskID int64) {
	if m == nil || m.Store == nil || taskID <= 0 {
		return
	}
	records, err := m.Store.ListDNSCleanupRecordsByTask(taskID)
	if err != nil {
		logger().Warn("查询任务 DNS 清理记录失败", "task_id", taskID, "error", SafeError(err))
		return
	}
	now := time.Now().UTC()
	for index := range records {
		record := &records[index]
		if record.State != model.DNSCleanupStateActive {
			continue
		}
		if err := m.Store.QueueDNSCleanupRecord(record.ID, now); err != nil {
			logger().Warn("任务 DNS 清理记录转为待清理失败",
				"task_id", taskID, "name", record.Name, "type", record.RecordType, "error", SafeError(err))
		}
	}
}

// markOrderDNSCleanupPending 把订单下所有 active 记录转为 pending。
func (m *Manager) markOrderDNSCleanupPending(orderID int64) {
	if m == nil || m.Store == nil || orderID <= 0 {
		return
	}
	records, err := m.Store.ListDNSCleanupRecordsByOrder(orderID)
	if err != nil {
		logger().Warn("查询订单 DNS 清理记录失败", "order_id", orderID, "error", SafeError(err))
		return
	}
	now := time.Now().UTC()
	for index := range records {
		record := &records[index]
		if record.State != model.DNSCleanupStateActive {
			continue
		}
		if err := m.Store.QueueDNSCleanupRecord(record.ID, now); err != nil {
			logger().Warn("订单 DNS 清理记录转为待清理失败",
				"order_id", orderID, "name", record.Name, "type", record.RecordType, "error", SafeError(err))
		}
	}
}

// enqueueZotrusOrderChallenges 为订单挑战补登缺失的清理记录。
// 仅在记录不存在时写入，避免重置已有记录的重试次数。
func (m *Manager) enqueueZotrusOrderChallenges(order *model.ZotrusOrder) {
	if m == nil || m.Store == nil || order == nil || order.ID <= 0 {
		return
	}
	existing := make(map[string]bool)
	records, err := m.Store.ListDNSCleanupRecordsByOrder(order.ID)
	if err != nil {
		logger().Warn("查询订单 DNS 清理记录失败", "order_id", order.ID, "error", SafeError(err))
		return
	}
	for index := range records {
		record := &records[index]
		existing[dnsCleanupKey(order.TaskID, order.ID, record.Name, record.RecordType, record.Value)] = true
	}
	for index := range order.Challenges {
		challenge := &order.Challenges[index]
		name := strings.TrimSpace(challenge.RecordName)
		if name == "" {
			continue
		}
		recordType := normalizeDNSCleanupRecordType(challenge.RecordType)
		value := strings.TrimSpace(challenge.RecordValue)
		if value == "" {
			// 缺少记录值的历史订单无法安全重建清理请求，跳过而不是制造
			// 永远失败的重试行。
			logger().Warn("零信订单缺少验证记录值，跳过 DNS 清理登记",
				"task_id", order.TaskID, "order_id", order.ID, "name", name, "type", recordType)
			continue
		}
		key := dnsCleanupKey(order.TaskID, order.ID, name, recordType, value)
		if existing[key] {
			continue
		}
		cleanup := &model.DNSCleanupRecord{
			TaskID:        order.TaskID,
			ZotrusOrderID: order.ID,
			Domain:        strings.TrimSpace(challenge.Domain),
			Name:          name,
			RecordType:    recordType,
			Value:         value,
			Token:         challenge.Token,
			Reason:        "zotrus",
			State:         model.DNSCleanupStateActive,
		}
		if err := m.Store.UpsertDNSCleanupRecord(cleanup); err != nil {
			logger().Warn("零信 DNS 清理记录保存失败",
				"task_id", order.TaskID, "order_id", order.ID,
				"name", name, "type", recordType, "error", SafeError(err))
			continue
		}
		existing[key] = true
	}
}

// cleanupZotrusOrderDNSRecords 清理订单写入的全部验证记录。
// 补登缺失记录后立即按账户清理，失败保持 pending 由调度器继续重试。
func (m *Manager) cleanupZotrusOrderDNSRecords(order *model.ZotrusOrder) {
	if m == nil || m.Store == nil || order == nil || order.ID <= 0 {
		return
	}
	m.enqueueZotrusOrderChallenges(order)
	m.markOrderDNSCleanupPending(order.ID)
	records, err := m.Store.ListDNSCleanupRecordsByOrder(order.ID)
	if err != nil {
		logger().Warn("查询订单 DNS 清理记录失败", "order_id", order.ID, "error", SafeError(err))
		return
	}
	now := time.Now().UTC()
	for index := range records {
		record := &records[index]
		if record.State != model.DNSCleanupStatePending {
			continue
		}
		m.attemptDNSCleanup(record, now)
	}
}

// CleanupTaskDNSRecords 清理任务当前的所有 DNS 验证记录。
// 先补登当前零信订单挑战（仅缺失记录），再把任务下 active 记录转为待清理并立即尝试。
// 失败不会阻断调用方，记录保持 pending 由调度器继续重试。
func (m *Manager) CleanupTaskDNSRecords(taskID int64) {
	if m == nil || m.Store == nil || taskID <= 0 {
		return
	}
	if orders, err := m.Store.ListZotrusOrdersByTask(taskID); err != nil {
		logger().Warn("查询任务零信订单失败", "task_id", taskID, "error", SafeError(err))
	} else {
		for _, order := range orders {
			m.enqueueZotrusOrderChallenges(order)
		}
	}
	m.markTaskDNSCleanupPending(taskID)
	records, err := m.Store.ListDNSCleanupRecordsByTask(taskID)
	if err != nil {
		logger().Warn("查询任务 DNS 清理记录失败", "task_id", taskID, "error", SafeError(err))
		return
	}
	now := time.Now().UTC()
	for index := range records {
		record := &records[index]
		if record.State != model.DNSCleanupStatePending {
			continue
		}
		m.attemptDNSCleanup(record, now)
	}
}

// ExpireStaleZotrusOrders 把超过最大等待时间的待验证订单标记失败。
// 订单本身保留供排查，但立即清理其 DNS 记录；任务处于 waiting_dns 时一并
// 标记失败，避免调度器继续自动重试一个永远无法完成的订单。
func (m *Manager) ExpireStaleZotrusOrders(now time.Time) {
	if m == nil || m.Store == nil {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	orders, err := m.Store.ListStaleZotrusOrders(now.Add(-zotrusOrderMaxAge), dnsCleanupBatchSize)
	if err != nil {
		logger().Error("查询过期零信订单失败", "error", SafeError(err))
		return
	}
	for index := range orders {
		order := &orders[index]
		task, taskErr := m.Store.GetTask(order.TaskID)
		if taskErr != nil {
			logger().Warn("查询零信过期订单任务失败",
				"task_id", order.TaskID, "order_id", order.ID, "error", SafeError(taskErr))
			continue
		}
		// 运行中的任务可能正在重新写入该订单的记录，等本轮结束再处理。
		if task != nil && task.Status == "running" {
			continue
		}
		m.cleanupZotrusOrderDNSRecords(order)
		if err := m.Store.UpdateZotrusOrderStatus(order.ID, model.ZotrusOrderFailed, "", "validation window expired"); err != nil {
			logger().Warn("零信订单过期状态保存失败",
				"task_id", order.TaskID, "order_id", order.ID, "error", SafeError(err))
			continue
		}
		if task == nil || task.Status != "waiting_dns" {
			continue
		}
		// 目标流程 Beta 可能仍有其它证书组订单在验证，只有全部过期后
		// 才能把任务标记为失败。
		if remaining, listErr := m.Store.ListZotrusOrdersByTask(task.ID); listErr == nil {
			active := false
			for _, item := range remaining {
				if item.Status == model.ZotrusOrderPending || item.Status == model.ZotrusOrderVerifying {
					active = true
					break
				}
			}
			if active {
				continue
			}
		}
		message := i18n.Encode("task.message.zotrus_expired", nil)
		if err := m.Store.UpdateTaskResult(task.ID, "failed", message, task.LastRunAt, nil, task.CertID); err != nil {
			logger().Warn("零信过期任务状态保存失败",
				"task_id", task.ID, "order_id", order.ID, "error", SafeError(err))
			continue
		}
		m.Store.AddExecutionLogKey("task", task.ID, "error", "log.task.zotrus_expired", nil)
		logger().Info("零信订单已过期，任务标记失败", "task_id", task.ID, "order_id", order.ID)
	}
}

// ReconcileDNSCleanup 在启动或定期维护时回收孤儿记录。
// active 记录仅在仍属于运行中的任务或等待验证的零信订单时保留；
// 其余转为 pending 并立即尝试清理。
func (m *Manager) ReconcileDNSCleanup(now time.Time) {
	if m == nil || m.Store == nil {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now
	seen := make(map[int64]bool)
	// 每页处理后，被转 pending 的记录 updated_at 会刷新而不再命中 active 查询；
	// seen 防止全部记录仍然活跃时反复扫描同一页。
	for page := 0; page < 10; page++ {
		records, err := m.Store.ListActiveDNSCleanupRecords(cutoff, dnsCleanupBatchSize)
		if err != nil {
			logger().Error("查询孤儿 DNS 清理记录失败", "error", SafeError(err))
			return
		}
		progress := false
		for index := range records {
			record := &records[index]
			if seen[record.ID] {
				continue
			}
			seen[record.ID] = true
			progress = true
			if m.dnsCleanupRecordStillLive(record) {
				continue
			}
			if err := m.Store.QueueDNSCleanupRecord(record.ID, now); err != nil {
				logger().Warn("孤儿 DNS 清理记录转为待清理失败",
					"task_id", record.TaskID, "order_id", record.ZotrusOrderID,
					"name", record.Name, "type", record.RecordType, "error", SafeError(err))
			}
		}
		if !progress || len(records) < dnsCleanupBatchSize {
			break
		}
	}
	m.ProcessPendingDNSCleanup(now)
}

// dnsCleanupRecordStillLive 判断 active 记录是否仍属于进行中的签发或零信订单。
func (m *Manager) dnsCleanupRecordStillLive(record *model.DNSCleanupRecord) bool {
	if record == nil {
		return false
	}
	taskID := record.TaskID
	if record.ZotrusOrderID > 0 {
		order, err := m.Store.GetZotrusOrderByID(record.ZotrusOrderID)
		if err != nil || order == nil {
			return false
		}
		if order.Status != model.ZotrusOrderPending && order.Status != model.ZotrusOrderVerifying {
			return false
		}
		if taskID <= 0 {
			taskID = order.TaskID
		}
	} else if taskID <= 0 {
		// 无任务、无订单的 active 记录无法确认归属，按孤儿处理。
		return false
	}
	if taskID <= 0 {
		return false
	}
	task, err := m.Store.GetTask(taskID)
	if err != nil || task == nil {
		return false
	}
	// 进程启动时 ResetRunningTasks 会把中断任务改回 pending，因此遗留的
	// active 记录不会因为任务状态 running 被误判为仍在用。
	return task.Status == "running" || task.Status == "waiting_dns"
}

// ProcessPendingDNSCleanup 处理到期的待清理记录。
// 成功删除跟踪行；失败按指数退避重试，达到上限后删除并记录错误。
func (m *Manager) ProcessPendingDNSCleanup(now time.Time) {
	if m == nil || m.Store == nil {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	records, err := m.Store.ListPendingDNSCleanupRecords(now, dnsCleanupBatchSize)
	if err != nil {
		logger().Error("查询待清理 DNS 记录失败", "error", SafeError(err))
		return
	}
	for index := range records {
		m.attemptDNSCleanup(&records[index], now)
	}
}
