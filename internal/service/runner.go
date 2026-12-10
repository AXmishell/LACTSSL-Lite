package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"strings"
	"time"

	acmeclient "lactssl/internal/acme/client"
	"lactssl/internal/certcrypto"
	"lactssl/internal/i18n"
	"lactssl/internal/model"
	"lactssl/internal/util"
)

// RunOptions 控制一次任务执行时的签发行为。
type RunOptions struct {
	// ForceIssue 强制重新签发，即使已经存在仍在有效期内的证书。
	ForceIssue bool
	// ResumeZotrus 表示继续已有零信订单：重新写入 DNS 记录后再次验证。
	// 后台调度的自动重试与内部继续接口都使用该模式。
	ResumeZotrus bool
	// Task 是调用方已完成授权检查的任务快照。非空时 RunTask 直接执行快照，
	// 不再按 ID 重新读取，避免“检查时任务 A、执行时任务 B”的 TOCTOU。
	// 调度器等内部触发不传快照，仍读取最新任务。
	Task *model.Task
}

// RunTask 执行一次证书申请或续期任务。trigger 是 task.trigger.* 翻译 key。
func (m *Manager) RunTask(taskID int64, trigger string) error {
	return m.RunTaskWithOptions(taskID, trigger, RunOptions{})
}

// RunTaskWithOptions 按指定选项执行任务。
func (m *Manager) RunTaskWithOptions(taskID int64, trigger string, opts RunOptions) error {
	ctx, cancel := context.WithCancel(context.Background())
	run := &taskRun{ctx: ctx, cancel: cancel, done: make(chan struct{})}
	if _, loaded := m.running.LoadOrStore(taskID, run); loaded {
		cancel()
		return i18n.E("task.error.running")
	}
	defer func() {
		m.running.CompareAndDelete(taskID, run)
		close(run.done)
		cancel()
	}()

	task := opts.Task
	if task == nil {
		loaded, err := m.Store.GetTask(taskID)
		if err != nil {
			return i18n.E("task.error.not_found", "error", err.Error())
		}
		task = loaded
	} else if task.ID != taskID {
		return i18n.E("task.error.not_found", "error", "task snapshot id mismatch")
	}
	// 已停止的任务允许手动重新运行：先恢复为 pending，避免被 StartTaskRun 拒绝。
	if task.Status == "stopped" {
		if err := m.Store.ResetTaskToPending(task.ID); err != nil {
			return i18n.E("task.error.update_status_failed", "error", err.Error())
		}
		task.Status = "pending"
	}
	if run.stopped.Load() {
		return errTaskStopped
	}

	pipeline := task.EffectivePipeline()
	current := m.Locale()
	triggerText := i18n.T(current, trigger, nil)

	start := time.Now().UTC()
	started, err := m.Store.StartTaskRun(task.ID, i18n.Encode("task.status.running", map[string]any{"trigger": triggerText}), start)
	if err != nil {
		return i18n.E("task.error.update_status_failed", "error", err.Error())
	}
	if !started || run.stopped.Load() {
		return errTaskStopped
	}
	m.Store.AddLogKey("task", task.ID, "info", "log.task.started", map[string]any{"name": task.Name, "domains": strings.Join(task.Domains, ", ")})
	logger().Info("任务开始", "task_id", task.ID, "trigger", trigger, "domains", strings.Join(task.Domains, ","))

	err = m.executeTask(ctx, run, task, pipeline, opts)
	if err != nil {
		// 用户停止优先级最高：无论执行到哪一步，都写入 stopped 并跳过后续通知。
		if errors.Is(err, context.Canceled) || errors.Is(err, errTaskStopped) || ctx.Err() != nil {
			certID := task.CertID
			if latest, latestErr := m.Store.LatestTaskCertificate(task.ID); latestErr == nil && latest != nil {
				certID = latest.ID
			}
			// StopTaskRun 允许 stopped 状态再次写入，用于补写停止期间刚签发的证书 ID。
			_, _ = m.Store.StopTaskRun(task.ID, i18n.Encode("task.message.stopped", nil), certID)
			m.Store.AddLogKey("task", task.ID, "warning", "log.task.stopped", nil)
			return nil
		}
		// 零信自动 DNS：本次轮询窗口内仍未完成验证，任务进入等待状态，
		// 保留已写入的记录并由后台调度自动重试，不按失败处理。
		var stillPending *ZotrusStillPendingError
		if errors.As(err, &stillPending) {
			if ctx.Err() != nil {
				return errTaskStopped
			}
			orders, _ := m.Store.ListZotrusOrdersByTask(task.ID)
			applied, waitErr := m.markZotrusWaiting(task, orders, &start)
			if waitErr != nil {
				return i18n.E("task.error.update_status_failed", "error", waitErr.Error())
			}
			if !applied {
				return errTaskStopped
			}
			return nil
		}
		// 限流不是普通失败：记录恢复时间并推迟任务，避免 6 小时后再次撞墙。
		var limited *RateLimitError
		if errors.As(err, &limited) {
			if handleErr := m.handleRateLimited(ctx, task, pipeline, limited, &start); handleErr != nil {
				return handleErr
			}
			return nil
		}
		logger().Error("任务失败", "task_id", task.ID, "error", SafeError(err))
		message := i18n.EncodeError(err)
		if len(message) > 800 {
			message = truncate(i18n.ErrorText(current, err), 800)
		}
		next := (*time.Time)(nil)
		if task.AutoRenew && task.Enabled {
			t := time.Now().UTC().Add(6 * time.Hour)
			next = &t
		}
		applied, finishErr := m.Store.FinishTaskRun(task.ID, "failed", message, &start, next, task.CertID)
		if finishErr != nil {
			return i18n.E("task.error.update_status_failed", "error", finishErr.Error())
		}
		if !applied {
			return nil
		}
		m.Store.AddLogKey("task", task.ID, "error", "log.task.failed", map[string]any{"message": i18n.ErrorText(current, err)})
		if ctx.Err() == nil {
			m.notifyTaskResult(task, pipeline, nil, "failed", message)
		}
		return err
	}
	return nil
}

// RunTaskQueued 以受限并发执行任务，供批量触发使用，避免同时发起过多签发。
func (m *Manager) RunTaskQueued(taskID int64, trigger string, opts RunOptions) error {
	// 排队期间也做去重，避免连续两次批量执行让同一任务重复签发。
	if _, loaded := m.queued.LoadOrStore(taskID, true); loaded {
		return i18n.E("task.error.running")
	}
	defer m.queued.Delete(taskID)
	if m.batchSem != nil {
		m.batchSem <- struct{}{}
		defer func() { <-m.batchSem }()
	}
	return m.RunTaskWithOptions(taskID, trigger, opts)
}

// executeTask 按任务流程顺序执行申请、部署与通知模块。
func (m *Manager) executeTask(ctx context.Context, run *taskRun, task *model.Task, pipeline []model.PipelineNode, opts RunOptions) error {
	if model.IsTargetFlow(task.FlowMode) {
		return m.executeTargetFlow(ctx, run, task, pipeline, opts)
	}

	applyNode, found := findPipelineNode(pipeline, model.PipelineApply)
	if !found {
		return i18n.E("task.error.apply_node_missing")
	}

	cert, issued, err := m.runApplyNode(ctx, task, applyNode, opts)
	if err != nil {
		return err
	}
	// 证书可能已经签发生效并保存，此时停止任务只需保留证书、跳过部署与通知。
	if ctx.Err() != nil {
		return errTaskStopped
	}

	// SM2 双证书由部署目标自行决定是否接收：不支持的目标只部署 ECC/RSA
	// 主证书，并在部署记录与任务日志中明确提示，不再整体拒绝部署。
	deployErrors, deployedCount, deployErr := m.runDeployNodes(ctx, task, cert, pipeline)
	if applyNode.Config.NoKeyStorage || task.NoKeyStorage {
		// 部署已经完成，及时丢弃内存中的明文私钥，缩短密钥驻留时间。
		cert.KeyPEM = ""
	}
	if deployErr != nil {
		return deployErr
	}

	status := "success"
	message := i18n.Encode("task.message.success", nil)
	if len(deployErrors) > 0 {
		status = "partial"
		key := "task.message.partial"
		if !issued {
			key = "task.message.reused_partial"
		}
		message = i18n.Encode(key, map[string]any{"message": truncate(strings.Join(deployErrors, "; "), 600)})
	} else if deployedCount > 0 {
		key := "task.message.deployed"
		if !issued {
			key = "task.message.reused_deployed"
		}
		message = i18n.Encode(key, map[string]any{"count": deployedCount})
	} else if !issued {
		message = i18n.Encode("task.message.reused", nil)
	}

	if ctx.Err() != nil {
		return errTaskStopped
	}
	next := NextRenewTimeFor(cert.NotBefore, cert.NotAfter, task.RenewDays, task.AutoRenew && task.Enabled)
	now := time.Now().UTC()
	applied, err := m.Store.FinishTaskRun(task.ID, status, message, &now, next, cert.ID)
	if err != nil {
		return i18n.E("task.error.update_status_failed", "error", err.Error())
	}
	if !applied {
		return errTaskStopped
	}
	logger().Info("任务完成", "task_id", task.ID, "status", status, "issued", issued, "deployed", deployedCount)
	if ctx.Err() != nil {
		return errTaskStopped
	}
	if !run.beginNotify() {
		return errTaskStopped
	}
	m.notifyTaskResult(task, pipeline, cert, status, message)
	return nil
}

// markZotrusWaiting 把任务切换到等待自动 DNS 验证状态，并记录已写入的记录。
// 目标流程 Beta 可能有多个证书组订单，因此这里记录全部待验证订单。
func (m *Manager) markZotrusWaiting(task *model.Task, orders []*model.ZotrusOrder, start *time.Time) (bool, error) {
	certID := task.CertID
	if latest, latestErr := m.Store.LatestTaskCertificate(task.ID); latestErr == nil && latest != nil {
		certID = latest.ID
	}
	message := i18n.Encode("task.message.waiting_dns", nil)
	applied, err := m.Store.FinishTaskRun(task.ID, "waiting_dns", message, start, nil, certID)
	if err != nil || !applied {
		return applied, err
	}
	m.Store.AddLogKey("task", task.ID, "info", "log.task.zotrus_waiting", nil)
	parts := make([]string, 0, len(orders))
	for _, order := range orders {
		if order == nil || (order.Status != model.ZotrusOrderPending && order.Status != model.ZotrusOrderVerifying) {
			continue
		}
		for _, challenge := range order.Challenges {
			m.Store.AddLogKey("task", task.ID, "info", "log.task.zotrus_record", map[string]any{
				"domain": challenge.Domain,
				"name":   challenge.RecordName,
				"type":   challenge.RecordType,
				"value":  challenge.RecordValue,
			})
		}
		parts = append(parts, zotrusSummary(order))
	}
	logger().Info("任务等待零信 DNS 验证", "task_id", task.ID, "records", strings.Join(parts, "; "))
	return true, nil
}

func findPipelineNode(nodes []model.PipelineNode, nodeType string) (model.PipelineNode, bool) {
	for _, node := range nodes {
		if node.Type == nodeType && node.Enabled {
			return node, true
		}
	}
	return model.PipelineNode{}, false
}

// runApplyNode 执行申请证书模块。返回的 bool 表示本次是否真的签发了新证书。
func (m *Manager) runApplyNode(ctx context.Context, task *model.Task, node model.PipelineNode, opts RunOptions) (*model.Certificate, bool, error) {
	return m.runApplyForDomains(ctx, task, node, opts, nil)
}

// applyChallenge 描述目标流程本次签发使用的验证方式。
// nil 表示沿用原有 DNS-01 行为。
type applyChallenge struct {
	Type   string // "http01"
	HTTP01 acmeclient.HTTP01Provider
}

// runApplyForDomains 与 runApplyNode 相同，但允许目标流程 Beta 为每个证书组
// 传入独立的域名集合。nil 表示沿用节点或任务上的域名配置。
func (m *Manager) runApplyForDomains(ctx context.Context, task *model.Task, node model.PipelineNode, opts RunOptions, override []string) (*model.Certificate, bool, error) {
	return m.runApplyForDomainsChallenge(ctx, task, node, opts, override, nil)
}

// runApplyForDomainsChallenge 是 runApplyForDomains 的验证方式扩展版本：
// challenge 非空时跳过 DNS 路由要求，并把 HTTP-01 presenter 传给 ACME 客户端。
func (m *Manager) runApplyForDomainsChallenge(ctx context.Context, task *model.Task, node model.PipelineNode, opts RunOptions, override []string, challenge *applyChallenge) (*model.Certificate, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg := node.Config
	domains := util.NormalizeDomains(override)
	if len(domains) == 0 {
		domains = util.NormalizeDomains(cfg.Domains)
	}
	if len(domains) == 0 {
		domains = util.NormalizeDomains(task.Domains)
	}
	if len(domains) == 0 {
		return nil, false, i18n.E("task.error.domains_empty")
	}

	caValue := cfg.CA
	if caValue == "" {
		caValue = task.CA
	}
	if caValue == "" {
		caValue, _ = m.Store.GetSetting("acme.ca")
	}
	if caValue == "" {
		caValue = "letsencrypt"
	}
	poolID := m.CAPoolIDForTask(task, cfg)
	_, isPrivateCA := ParsePrivateCAValue(caValue)

	// 私有 CA 允许单标签域名（如 localhost）；公共 ACME CA 仍要求多标签域名。
	for _, d := range domains {
		if !validTaskDomain(d, isPrivateCA) {
			return nil, false, i18n.E("task.error.domain_invalid", "domain", d)
		}
	}

	// 私有 CA 不参与公共 ACME 调度组；显式配置的私有 CA 优先。
	var candidates []CACandidate
	var err error
	if !isPrivateCA && poolID > 0 {
		// 先只读加载候选用于证书复用判断；真正签发前再推进轮询游标。
		candidates, err = m.SelectCACandidates(poolID, false)
		if err != nil {
			return nil, false, err
		}
		for _, candidate := range candidates {
			if candidate.Value == "zotrus" {
				return nil, false, i18n.E("service.zotrus.pool_unsupported")
			}
		}
	}

	keyType := cfg.KeyType
	if keyType == "" {
		keyType = task.KeyType
	}
	if keyType == "" {
		keyType, _ = m.Store.GetSetting("acme.key_type")
	}
	if keyType == "" {
		keyType = "ecdsa"
	}
	if keyType == "sm2" && (strings.TrimSpace(caValue) != "zotrus" || poolID > 0) {
		return nil, false, i18n.E("task.error.sm2_ca_required")
	}
	noKeyStorage := cfg.NoKeyStorage || task.NoKeyStorage
	if strings.TrimSpace(caValue) == "zotrus" && poolID > 0 {
		return nil, false, i18n.E("service.zotrus.pool_unsupported")
	}

	nodeName := node.Name
	if nodeName == "" {
		nodeName = i18n.T(m.Locale(), "task.node.apply", nil)
	}

	// 证书仍在有效期内且不处于续期窗口时，复用已有证书，只执行后续部署节点。
	// 手动执行、批量执行、重复任务都会经过这里，避免无意中消耗 CA 配额。
	allowedCAs := map[string]bool{}
	if isPrivateCA || len(candidates) == 0 {
		allowedCAs[caValue] = true
	} else {
		for _, candidate := range candidates {
			allowedCAs[candidate.Value] = true
		}
	}
	// 不存储私钥时不能复用历史证书：部署需要私钥，而复用不会重新生成，
	// 因此每次执行都重新签发并在本次运行内临时使用私钥。
	// 零信继续验证必须完成已有订单，不能在这里被证书复用短路。
	if !opts.ForceIssue && !noKeyStorage && !opts.ResumeZotrus {
		if cert, ok := m.findReusableCertificate(task, caValue, allowedCAs, keyType, domains); ok {
			if strings.TrimSpace(caValue) == "zotrus" {
				// 证书已落库但上次进程可能在删除订单前退出；复用证书时顺手清理
				// 订单遗留的验证记录，再删除订单。
				if order, orderErr := m.Store.GetZotrusOrderByTask(task.ID); orderErr == nil && order != nil {
					m.cleanupZotrusOrderDNSRecords(order)
				}
				_ = m.Store.DeleteZotrusOrderByTask(task.ID)
			}
			m.Store.AddLogKey("task", task.ID, "info", "log.task.reused", map[string]any{
				"time": cert.NotAfter.Local().Format("2006-01-02 15:04:05"),
			})
			return cert, false, nil
		}
	} else if noKeyStorage {
		m.Store.AddLogKey("task", task.ID, "info", "log.task.no_key_storage", nil)
	} else {
		m.Store.AddLogKey("task", task.ID, "info", "log.task.force_issue", nil)
	}
	isTargetHTTP01 := task.FlowMode == model.FlowTargetHTTP01
	if !isPrivateCA && poolID > 0 {
		// 确认需要签发后再推进游标，确保证书复用不会打乱轮询顺序。
		candidates, err = m.SelectCACandidates(poolID, true)
		if err != nil {
			return nil, false, err
		}
		for _, candidate := range candidates {
			// 零信由独立的 zotrusacme 客户端处理，不参与通用 CA 调度组。
			if candidate.Value == "zotrus" {
				return nil, false, i18n.E("service.zotrus.pool_unsupported")
			}
		}
	}

	var result *ACMEResult
	var sm2Bundle *model.CertificateBundle
	usedCA := caValue
	usedLabel := caValue
	usedZotrusOrderID := int64(0)
	issued := false
	// 零信 HTTP-01 走 zotrusacme 独立实现：使用 tokenPath/tokenType 扩展，
	// 并按官方客户端行为写入 token。
	if poolID == 0 && strings.TrimSpace(caValue) == "zotrus" && challenge != nil && strings.EqualFold(challenge.Type, "http01") {
		var sm2ChallengeBundle *model.CertificateBundle
		result, sm2ChallengeBundle, err = m.obtainZotrusHTTP01(ctx, task, caValue, domains, keyType, challenge.HTTP01, noKeyStorage)
		if err != nil {
			if limited := rateLimitErrorFrom(err); limited != nil {
				return nil, false, limited
			}
			return nil, false, err
		}
		cert, saveErr := m.saveIssuedCertificate(task, domains, caValue, result, sm2ChallengeBundle, noKeyStorage, 0)
		if saveErr != nil {
			return nil, false, saveErr
		}
		return cert, true, nil
	}
	// 零信 DNS-01 仍走专用订单流程（tokenPath/tokenType 为 CNAME 扩展）。
	if strings.TrimSpace(caValue) == "zotrus" && !isTargetHTTP01 {
		if poolID > 0 {
			return nil, false, i18n.E("service.zotrus.pool_unsupported")
		}
		email, _ := m.Store.GetSetting("acme.email")
		if strings.TrimSpace(email) == "" {
			return nil, false, i18n.E("task.error.acme_email_required")
		}
		zotrusCA, caErr := m.ResolveCA(caValue)
		if caErr != nil {
			return nil, false, caErr
		}
		if label := zotrusCA.Localized(m.Locale()).Label; label != "" {
			usedLabel = label
		}
		if keyType == "sm2" {
			if noKeyStorage {
				return nil, false, i18n.E("service.sm2.no_key_storage_unsupported")
			}
			if model.IsTargetFlow(task.FlowMode) {
				eabKid, eabHMAC := m.loadCAEABSettings(zotrusCA.Value)
				order, orderErr := m.findReusableZotrusOrderByDomains(task.ID, domains, "sm2")
				if orderErr != nil {
					return nil, false, orderErr
				}
				if order == nil || order.SM2 == nil {
					order, orderErr = m.createZotrusSM2OrderCore(ctx, task, zotrusCA, domains, email, eabKid, eabHMAC)
					if orderErr != nil {
						if limited := rateLimitErrorFrom(orderErr); limited != nil {
							return nil, false, limited
						}
						return nil, false, orderErr
					}
				}
				usedZotrusOrderID = order.ID
				m.Store.AddLogKey("task", task.ID, "info", "log.task.applying_ca", map[string]any{"node": nodeName, "ca": usedLabel})
				cleanup, presentErr := m.prepareZotrusRecords(task, order)
				if presentErr != nil {
					return nil, false, presentErr
				}
				m.waitZotrusRecords(ctx, order)
				current, bundle, completeErr := m.completeZotrusSM2Order(ctx, zotrusCA, email, order)
				if completeErr != nil {
					var stillPending *ZotrusStillPendingError
					if errors.As(completeErr, &stillPending) {
						return nil, false, completeErr
					}
					cleanup()
					if limited := rateLimitErrorFrom(completeErr); limited != nil {
						return nil, false, limited
					}
					return nil, false, completeErr
				}
				cleanup()
				result = current
				sm2Bundle = bundle
				issued = true
			} else if opts.ResumeZotrus {
				order, orderErr := m.Store.GetZotrusOrderByTask(task.ID)
				if orderErr != nil {
					return nil, false, orderErr
				}
				if order == nil || order.SM2 == nil {
					return nil, false, i18n.E("service.sm2.order_missing")
				}
				if !sameDomainSet(order.Domains, domains) || order.KeyType != "sm2" {
					return nil, false, i18n.E("service.zotrus.order_stale")
				}
				usedZotrusOrderID = order.ID
				m.Store.AddLogKey("task", task.ID, "info", "log.task.applying_ca", map[string]any{"node": nodeName, "ca": usedLabel})
				cleanup, presentErr := m.prepareZotrusRecords(task, order)
				if presentErr != nil {
					return nil, false, presentErr
				}
				m.waitZotrusRecords(ctx, order)
				current, bundle, completeErr := m.completeZotrusSM2Order(ctx, zotrusCA, email, order)
				if completeErr != nil {
					var stillPending *ZotrusStillPendingError
					if errors.As(completeErr, &stillPending) {
						// 记录仍在验证中，保留 DNS 记录由后台调度继续重试。
						return nil, false, completeErr
					}
					cleanup()
					if limited := rateLimitErrorFrom(completeErr); limited != nil {
						return nil, false, limited
					}
					return nil, false, completeErr
				}
				cleanup()
				result = current
				sm2Bundle = bundle
				issued = true
			} else {
				eabKid, eabHMAC := m.loadCAEABSettings(zotrusCA.Value)
				m.Store.AddLogKey("task", task.ID, "info", "log.task.applying_ca", map[string]any{"node": nodeName, "ca": usedLabel})
				pending, createErr := m.createZotrusSM2Order(ctx, task, zotrusCA, domains, email, eabKid, eabHMAC)
				if createErr != nil {
					if limited := rateLimitErrorFrom(createErr); limited != nil {
						return nil, false, limited
					}
					return nil, false, createErr
				}
				usedZotrusOrderID = pending.ID
				cleanup, presentErr := m.prepareZotrusRecords(task, pending)
				if presentErr != nil {
					return nil, false, presentErr
				}
				m.waitZotrusRecords(ctx, pending)
				current, bundle, completeErr := m.completeZotrusSM2Order(ctx, zotrusCA, email, pending)
				if completeErr != nil {
					var stillPending *ZotrusStillPendingError
					if errors.As(completeErr, &stillPending) {
						// 记录仍在验证中，保留 DNS 记录由后台调度继续重试。
						return nil, false, completeErr
					}
					cleanup()
					if limited := rateLimitErrorFrom(completeErr); limited != nil {
						return nil, false, limited
					}
					return nil, false, completeErr
				}
				cleanup()
				result = current
				sm2Bundle = bundle
				issued = true
			}
		} else {
			zotrusKeyType := certificateKeyType(keyType)
			if model.IsTargetFlow(task.FlowMode) {
				// 目标流程 Beta 一个任务可能有多个证书组订单：按域名集合
				// 查找可继续验证的订单，没有则为当前组新建订单。
				eabKid, eabHMAC := m.loadCAEABSettings(zotrusCA.Value)
				order, orderErr := m.findReusableZotrusOrderByDomains(task.ID, domains, string(zotrusKeyType))
				if orderErr != nil {
					return nil, false, orderErr
				}
				if order == nil {
					order, orderErr = m.createZotrusOrderCore(ctx, task, zotrusCA, domains, zotrusKeyType, email, eabKid, eabHMAC)
					if orderErr != nil {
						if limited := rateLimitErrorFrom(orderErr); limited != nil {
							return nil, false, limited
						}
						return nil, false, orderErr
					}
				}
				usedZotrusOrderID = order.ID
				m.Store.AddLogKey("task", task.ID, "info", "log.task.applying_ca", map[string]any{"node": nodeName, "ca": usedLabel})
				cleanup, presentErr := m.prepareZotrusRecords(task, order)
				if presentErr != nil {
					return nil, false, presentErr
				}
				m.waitZotrusRecords(ctx, order)
				current, completeErr := m.completeZotrusOrder(ctx, zotrusCA, zotrusKeyType, email, order)
				if completeErr != nil {
					var stillPending *ZotrusStillPendingError
					if errors.As(completeErr, &stillPending) {
						// 记录仍在验证中，保留 DNS 记录由后台调度继续重试。
						return nil, false, completeErr
					}
					cleanup()
					if limited := rateLimitErrorFrom(completeErr); limited != nil {
						return nil, false, limited
					}
					return nil, false, completeErr
				}
				cleanup()
				result = current
				issued = true
			} else if opts.ResumeZotrus {
				order, orderErr := m.Store.GetZotrusOrderByTask(task.ID)
				if orderErr != nil {
					return nil, false, orderErr
				}
				if order == nil {
					return nil, false, i18n.E("service.zotrus.order_missing")
				}
				if !sameDomainSet(order.Domains, domains) || order.KeyType != string(zotrusKeyType) {
					return nil, false, i18n.E("service.zotrus.order_stale")
				}
				usedZotrusOrderID = order.ID
				m.Store.AddLogKey("task", task.ID, "info", "log.task.applying_ca", map[string]any{"node": nodeName, "ca": usedLabel})
				cleanup, presentErr := m.prepareZotrusRecords(task, order)
				if presentErr != nil {
					return nil, false, presentErr
				}
				m.waitZotrusRecords(ctx, order)
				current, completeErr := m.completeZotrusOrder(ctx, zotrusCA, zotrusKeyType, email, order)
				if completeErr != nil {
					var stillPending *ZotrusStillPendingError
					if errors.As(completeErr, &stillPending) {
						// 记录仍在验证中，保留 DNS 记录由后台调度继续重试。
						return nil, false, completeErr
					}
					cleanup()
					if limited := rateLimitErrorFrom(completeErr); limited != nil {
						return nil, false, limited
					}
					return nil, false, completeErr
				}
				cleanup()
				result = current
				issued = true
			} else {
				eabKid, eabHMAC := m.loadCAEABSettings(zotrusCA.Value)
				m.Store.AddLogKey("task", task.ID, "info", "log.task.applying_ca", map[string]any{"node": nodeName, "ca": usedLabel})
				pending, createErr := m.createZotrusOrder(ctx, task, zotrusCA, domains, zotrusKeyType, email, eabKid, eabHMAC)
				if createErr != nil {
					if limited := rateLimitErrorFrom(createErr); limited != nil {
						return nil, false, limited
					}
					return nil, false, createErr
				}
				usedZotrusOrderID = pending.ID
				cleanup, presentErr := m.prepareZotrusRecords(task, pending)
				if presentErr != nil {
					return nil, false, presentErr
				}
				m.waitZotrusRecords(ctx, pending)
				current, completeErr := m.completeZotrusOrder(ctx, zotrusCA, zotrusKeyType, email, pending)
				if completeErr != nil {
					var stillPending *ZotrusStillPendingError
					if errors.As(completeErr, &stillPending) {
						// 记录仍在验证中，保留 DNS 记录由后台调度继续重试。
						return nil, false, completeErr
					}
					cleanup()
					if limited := rateLimitErrorFrom(completeErr); limited != nil {
						return nil, false, limited
					}
					return nil, false, completeErr
				}
				cleanup()
				result = current
				issued = true
			}
		}
	} else if caID, isPrivate := ParsePrivateCAValue(caValue); isPrivate {
		ca, caErr := m.Store.GetPrivateCA(caID)
		if caErr != nil {
			return nil, false, i18n.E("task.error.private_ca_not_found")
		}
		if time.Now().After(ca.NotAfter) {
			return nil, false, i18n.E("task.error.private_ca_expired")
		}
		if ctx.Err() != nil {
			return nil, false, errTaskStopped
		}
		m.Store.AddLogKey("task", task.ID, "info", "log.task.applying_private", map[string]any{"node": nodeName, "ca": ca.Name})
		result, err = IssuePrivateCertificate(ca, PrivateCertRequest{Domains: domains, KeyType: keyType, ValidDays: 365})
		if err != nil {
			return nil, false, err
		}
		if ctx.Err() != nil {
			return nil, false, errTaskStopped
		}
		result.FullchainPEM = result.CertPEM + m.privateCAChain(ca)
	} else {
		email, _ := m.Store.GetSetting("acme.email")
		if strings.TrimSpace(email) == "" {
			return nil, false, i18n.E("task.error.acme_email_required")
		}

		// HTTP-01 不需要 DNS 账户：验证文件由站点侧 presenter 写入。
		// 保持变量声明以复用后续 Obtain 调用。
		var dnsRoutes []model.DNSRoute
		if challenge == nil {
			var routeErr error
			dnsRoutes, routeErr = m.resolveTaskDNSRoutes(task, cfg, domains)
			if routeErr != nil {
				return nil, false, routeErr
			}
			if len(dnsRoutes) == 0 {
				return nil, false, i18n.E("task.error.dns_account_required")
			}
		}

		if len(candidates) == 0 {
			label := caValue
			if ca, resolveErr := m.ResolveCA(caValue); resolveErr == nil {
				if localized := ca.Localized(m.Locale()).Label; localized != "" {
					label = localized
				}
			}
			candidates = []CACandidate{{Value: caValue, Label: label}}
		}
		attempts := make([]CAFailure, 0, len(candidates))
		for index, candidate := range candidates {
			if ctx.Err() != nil {
				return nil, false, errTaskStopped
			}
			eabKid, eabHMAC := m.loadCAEABSettings(candidate.Value)
			m.Store.AddLogKey("task", task.ID, "info", "log.task.applying_ca", map[string]any{"node": nodeName, "ca": candidate.Label})
			req := ACMERequest{
				Domains:   domains,
				DNSRoutes: dnsRoutes,
				TaskID:    task.ID,
				CA:        candidate.Value,
				KeyType:   keyType,
				Email:     email,
				EABKid:    eabKid,
				EABHMAC:   eabHMAC,
			}
			if challenge != nil {
				req.Challenge = challenge.Type
				req.HTTP01 = challenge.HTTP01
			}
			current, obtainErr := m.Obtain(ctx, req)
			if obtainErr == nil {
				result = current
				usedCA = candidate.Value
				usedLabel = candidate.Label
				issued = true
				break
			}
			if !shouldFailoverCA(obtainErr) {
				return nil, false, obtainErr
			}
			attempts = append(attempts, CAFailure{CA: candidate.Value, Label: candidate.Label, Err: obtainErr})
			if index < len(candidates)-1 {
				m.Store.AddLogKey("task", task.ID, "warning", "log.task.ca_failover", map[string]any{
					"from":  candidate.Label,
					"to":    candidates[index+1].Label,
					"error": i18n.ErrorText(m.Locale(), obtainErr),
				})
				acmeLogger().Warn("ACME CA 故障转移",
					"layer", "service",
					"task_id", task.ID,
					"from", candidate.Label,
					"to", candidates[index+1].Label,
					"error", SafeError(obtainErr),
				)
			}
		}
		if !issued {
			// 单 CA 任务保持原有错误形态，避免把普通签发失败包装成调度组错误。
			if poolID == 0 && len(attempts) == 1 {
				return nil, false, attempts[0].Err
			}
			return nil, false, newCAPoolError(poolID, m.CAPoolName(poolID), attempts)
		}
		if len(candidates) > 1 {
			m.Store.AddLogKey("task", task.ID, "info", "log.task.ca_used", map[string]any{"ca": usedLabel})
		}
	}
	cert, err := m.saveIssuedCertificate(task, domains, usedCA, result, sm2Bundle, noKeyStorage, usedZotrusOrderID)
	if err != nil {
		return nil, false, err
	}
	return cert, true, nil
}

// saveIssuedCertificate 把签发结果落库，并处理 SM2 证书包、零信订单清理
// 以及不落盘私钥的临时内存使用。普通 ACME、零信 HTTP-01 与目标流程共用。
func (m *Manager) saveIssuedCertificate(task *model.Task, domains []string, usedCA string, result *ACMEResult, sm2Bundle *model.CertificateBundle, noKeyStorage bool, zotrusOrderID int64) (*model.Certificate, error) {
	m.Store.AddLogKey("task", task.ID, "success", "log.task.issued", map[string]any{"time": result.NotAfter.Local().Format("2006-01-02 15:04:05")})

	storedKeyPEM := result.KeyPEM
	if noKeyStorage {
		// 私钥不落库：数据库中只保存证书链和元数据。
		storedKeyPEM = ""
	}
	cert := &model.Certificate{
		TaskID:        task.ID,
		Domains:       domains,
		PrimaryDomain: domains[0],
		Issuer:        result.Issuer,
		CA:            usedCA,
		CertPEM:       result.CertPEM,
		KeyPEM:        storedKeyPEM,
		FullchainPEM:  result.FullchainPEM,
		Serial:        result.Serial,
		NotBefore:     result.NotBefore,
		NotAfter:      result.NotAfter,
		Status:        "valid",
	}
	if err := m.Store.CreateCertificate(cert); err != nil {
		return nil, i18n.E("task.error.save_cert_failed", "error", err.Error())
	}
	if sm2Bundle != nil {
		sm2Bundle.CertID = cert.ID
		if err := m.Store.CreateCertificateBundle(sm2Bundle); err != nil {
			// 证书包不完整时不能把 ECC 主证书当成完整结果留下。
			_ = m.Store.DeleteCertificate(cert.ID)
			return nil, i18n.E("task.error.save_cert_failed", "error", err.Error())
		}
		cert.HasSM2 = true
		cert.SM2Bundle = sm2Bundle
	}
	if strings.TrimSpace(usedCA) == "zotrus" && zotrusOrderID > 0 {
		// 证书已落库，仅删除本次使用的订单；目标流程其它证书组的
		// 待验证订单仍需保留，供后台继续重试。
		_ = m.Store.DeleteZotrusOrder(zotrusOrderID)
	}
	if noKeyStorage {
		// 落库后再把私钥挂到内存对象上，仅供本次任务流程的部署节点使用。
		// 该对象不会再次写库；任务结束后私钥随对象回收。
		cert.KeyPEM = result.KeyPEM
	}
	return cert, nil
}

// findReusableCertificate 查找可以复用的有效证书。
// 优先当前任务的证书，其次是同一 CA 下标识符集合完全相同的证书，
// 这样重复创建的任务也不会反复向上游 CA 下单。
func (m *Manager) findReusableCertificate(task *model.Task, caValue string, allowedCAs map[string]bool, keyType string, domains []string) (*model.Certificate, bool) {
	seen := map[int64]bool{}
	if cert, err := m.Store.LatestTaskCertificate(task.ID); err == nil && cert != nil {
		seen[cert.ID] = true
		if m.certificateReusable(cert, task.RenewDays, caValue, allowedCAs, keyType, domains) {
			return cert, true
		}
	}
	// 调度组可能包含多个 CA，需要同时列出组内所有 CA 的证书。
	cas := make([]string, 0, len(allowedCAs))
	for ca := range allowedCAs {
		cas = append(cas, ca)
	}
	certs, err := m.Store.ListReusableCertificatesForCAs(cas)
	if err != nil {
		return nil, false
	}
	for i := range certs {
		cert := &certs[i]
		if seen[cert.ID] {
			continue
		}
		if m.certificateReusable(cert, task.RenewDays, caValue, allowedCAs, keyType, domains) {
			return cert, true
		}
	}
	return nil, false
}

// certificateReusable 判断证书是否可以安全复用：
// 域名集合完全一致、CA 仍属于当前候选、私钥类型一致、未过期且尚未进入续期窗口。
func (m *Manager) certificateReusable(cert *model.Certificate, renewDays int, caValue string, allowedCAs map[string]bool, keyType string, domains []string) bool {
	if cert == nil || cert.ID == 0 {
		return false
	}
	if cert.Status != "" && cert.Status != "valid" {
		return false
	}
	if cert.RevokedAt != nil {
		return false
	}
	now := time.Now().UTC()
	if !cert.NotAfter.After(now) {
		return false
	}
	if cert.NotBefore.After(now) {
		return false
	}
	if len(allowedCAs) > 0 {
		if !allowedCAs[cert.CA] {
			return false
		}
	} else if cert.CA != caValue {
		return false
	}
	if !sameDomainSet(cert.Domains, domains) {
		return false
	}
	if keyType == "sm2" {
		bundle, err := m.Store.GetCertificateBundle(cert.ID)
		if err != nil || bundle == nil {
			return false
		}
		if strings.TrimSpace(bundle.SM2SignFullchainPEM) == "" || strings.TrimSpace(bundle.SM2EncFullchainPEM) == "" ||
			strings.TrimSpace(bundle.SM2SignKeyPEM) == "" || strings.TrimSpace(bundle.SM2EncKeyPEM) == "" {
			return false
		}
		if err := validateSM2Bundle(bundle, domains); err != nil {
			return false
		}
	} else {
		if strings.TrimSpace(cert.KeyPEM) == "" {
			return false
		}
		if !certificateKeyTypeMatches(cert.KeyPEM, keyType) {
			return false
		}
	}
	if renewalDue(cert.NotBefore, cert.NotAfter, renewDays) {
		return false
	}
	// 数据库记录可能损坏或被手工修改，复用前再校验证书本身覆盖域名且私钥匹配。
	if err := validateACMEResult(domains, &ACMEResult{CertPEM: cert.CertPEM, KeyPEM: cert.KeyPEM}); err != nil {
		return false
	}
	return true
}

// renewalDue 判断证书是否进入续期窗口。
// 使用 NotBefore..NotAfter 的原始寿命计算，避免按“剩余寿命”回推导致
// 短寿命证书永远不进入续期窗口。提前量超过寿命时与 NextRenewTime 一致，
// 改为在寿命的 2/3 处续期。
func renewalDue(notBefore, notAfter time.Time, renewDays int) bool {
	now := time.Now().UTC()
	if !notAfter.After(now) {
		return true
	}
	if renewDays <= 0 {
		renewDays = 30
	}
	lifetime := notAfter.Sub(notBefore)
	if lifetime <= 0 {
		lifetime = notAfter.Sub(now)
	}
	margin := time.Duration(renewDays) * 24 * time.Hour
	if margin >= lifetime {
		margin = lifetime / 3
	}
	return !now.Before(notAfter.Add(-margin))
}

// sameDomainSet 比较两个域名集合是否完全一致，忽略大小写、顺序和末尾的点。
func sameDomainSet(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	counts := make(map[string]int, len(left))
	for _, domain := range left {
		counts[normalizeDomain(domain)]++
	}
	for _, domain := range right {
		key := normalizeDomain(domain)
		counts[key]--
		if counts[key] < 0 {
			return false
		}
	}
	for _, count := range counts {
		if count != 0 {
			return false
		}
	}
	return true
}

func normalizeDomain(domain string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
}

// certificateKeyTypeMatches 校验已有私钥类型是否与任务当前配置一致。
func certificateKeyTypeMatches(keyPEM, keyType string) bool {
	key, err := certcrypto.ParsePEMPrivateKey([]byte(keyPEM))
	if err != nil {
		return false
	}
	want := certificateKeyType(keyType)
	switch k := key.(type) {
	case *rsa.PrivateKey:
		switch want {
		case certcrypto.RSA2048:
			return k.N.BitLen() == 2048
		case certcrypto.RSA4096:
			return k.N.BitLen() == 4096
		}
	case *ecdsa.PrivateKey:
		switch want {
		case certcrypto.EC256:
			return k.Curve == elliptic.P256()
		case certcrypto.EC384:
			return k.Curve == elliptic.P384()
		}
	}
	return false
}

// handleRateLimited 把限流错误转换为可展示状态，并把下次执行安排到 CA 给出的恢复时间。
func (m *Manager) handleRateLimited(ctx context.Context, task *model.Task, pipeline []model.PipelineNode, rateErr *RateLimitError, start *time.Time) error {
	now := time.Now().UTC()
	retryAt := rateErr.RetryAt.UTC()
	if !retryAt.After(now) {
		retryAt = now.Add(time.Hour)
	}
	// 留出一点边界余量，避免刚好卡在 CA 计算的重置时刻。
	retryAt = retryAt.Add(time.Minute)

	existing := m.existingTaskCertificate(task)
	hasExisting := existing != nil && existing.NotAfter.After(now)
	params := map[string]any{"time": retryAt.Local().Format("2006-01-02 15:04:05")}
	if hasExisting {
		params["expires"] = existing.NotAfter.Local().Format("2006-01-02 15:04:05")
	}

	// 未启用自动续期（或任务已暂停）时不会再有自动重试，
	// 不能继续展示“将于某时重试”的限流等待状态，按本次执行失败处理。
	autoRetry := task.AutoRenew && task.Enabled
	status := "rate_limited"
	messageKey := "task.message.rate_limited"
	logKey := "log.task.rate_limited"
	var next *time.Time
	if autoRetry {
		next = &retryAt
		if hasExisting {
			messageKey = "task.message.rate_limited_existing"
		}
	} else {
		status = "failed"
		messageKey = "task.message.rate_limited_no_retry"
		logKey = "log.task.rate_limited_no_retry"
		if hasExisting {
			messageKey = "task.message.rate_limited_no_retry_existing"
		}
	}
	message := i18n.Encode(messageKey, params)

	certID := task.CertID
	if existing != nil {
		certID = existing.ID
	}
	applied, err := m.Store.FinishTaskRun(task.ID, status, message, start, next, certID)
	if err != nil {
		return i18n.E("task.error.update_status_failed", "error", err.Error())
	}
	if !applied {
		return nil
	}
	m.Store.AddLogKey("task", task.ID, "warning", logKey, map[string]any{
		"time":  params["time"],
		"error": rateErr.Detail,
	})
	logger().Warn("任务因 CA 限流未能完成", "task_id", task.ID, "auto_retry", autoRetry, "retry_at", retryAt, "error", SafeError(rateErr))
	if ctx.Err() != nil {
		return nil
	}
	if autoRetry {
		m.notifyTaskResult(task, pipeline, existing, "rate_limited", message)
	} else {
		// 失败通知不携带现有证书，避免邮件按成功模板渲染。
		m.notifyTaskResult(task, pipeline, nil, "failed", message)
	}
	return nil
}

// existingTaskCertificate 返回任务当前可用的证书，用于限流提示中说明现有证书仍有效。
func (m *Manager) existingTaskCertificate(task *model.Task) *model.Certificate {
	if task.CertID > 0 {
		if cert, err := m.Store.GetCertificate(task.CertID); err == nil && cert != nil {
			return cert
		}
	}
	if cert, err := m.Store.LatestTaskCertificate(task.ID); err == nil {
		return cert
	}
	return nil
}

// resolveDeployNodeTarget 解析部署节点对应的执行目标。
// 凭据型目标查询 deploy_accounts；无凭据目标（local）使用临时账号，
// 历史 local 凭据也会在此转换为直连目标，执行链路不再依赖凭据。
func (m *Manager) resolveDeployNodeTarget(node model.PipelineNode) (*model.DeployAccount, ProviderDef, error) {
	deployType := strings.ToLower(strings.TrimSpace(node.Config.DeployType))
	if deployType != "" {
		def, found := DeployTypeInfo(deployType)
		if !found {
			return nil, ProviderDef{}, i18n.E("service.deploy.type_unsupported", "type", deployType)
		}
		if def.Credentialless {
			if node.Config.DeployAccountID != 0 {
				return nil, ProviderDef{}, i18n.E("task.error.deploy_target_conflict")
			}
			return CredentiallessDeployAccount(def, m.Locale()), def, nil
		}
	}
	if node.Config.DeployAccountID <= 0 {
		return nil, ProviderDef{}, i18n.E("task.error.deploy_node_no_target")
	}
	account, err := m.Store.GetDeployAccount(node.Config.DeployAccountID)
	if err != nil {
		return nil, ProviderDef{}, i18n.E("deploy.error.config_missing_id", "id", node.Config.DeployAccountID)
	}
	def, found := DeployTypeInfo(account.Type)
	if !found {
		return nil, ProviderDef{}, i18n.E("api.error.deploy_type_unsupported")
	}
	if def.Credentialless {
		// 历史 local 凭据：临时账号用于记录展示，保留原配置供参数兜底。
		temp := CredentiallessDeployAccount(def, m.Locale())
		temp.Config = account.Config
		return temp, def, nil
	}
	return account, def, nil
}

// runDeployNodes 依次执行任务流程中的部署模块，单个失败不会影响证书本身。
func (m *Manager) runDeployNodes(ctx context.Context, task *model.Task, cert *model.Certificate, pipeline []model.PipelineNode) ([]string, int, error) {
	deployErrors := []string{}
	deployed := 0
	for _, node := range pipeline {
		if node.Type != model.PipelineDeploy || !node.Enabled {
			continue
		}
		if ctx.Err() != nil {
			return deployErrors, deployed, errTaskStopped
		}
		account, def, err := m.resolveDeployNodeTarget(node)
		if err != nil {
			deployErrors = append(deployErrors, i18n.ErrorText(m.Locale(), err))
			m.Store.AddLogKey("deploy", task.ID, "error", "log.deploy.config_missing", map[string]any{"node": nodeName(node, m.Locale())})
			continue
		}
		deployCfg := node.Config.DeployConfig
		if def.Credentialless {
			deployCfg = FilterDeployConfig(def, deployCfg)
			// 历史任务可能还没有把凭据中的部署参数迁移到节点。
			if len(deployCfg) == 0 && len(account.Config) > 0 {
				deployCfg = ExtractDeployConfig(def, account.Config)
			}
		}
		ok, _, deployErr := m.deployOne(ctx, task, cert, account, deployCfg, nodeName(node, m.Locale()))
		if ctx.Err() != nil {
			return deployErrors, deployed, errTaskStopped
		}
		if ok {
			deployed++
		} else {
			deployErrors = append(deployErrors, account.Name+": "+truncate(i18n.ErrorText(m.Locale(), deployErr), 200))
		}
	}
	return deployErrors, deployed, nil
}

// deployOne 执行一次部署并写入部署记录。普通流程与目标流程 Beta 共用，
// 保证部署记录、日志和失败处理口径一致。第二个返回值表示目标不支持 SM2
// 双证书，本次只部署了 ECC/RSA 主证书。
func (m *Manager) deployOne(ctx context.Context, task *model.Task, cert *model.Certificate, account *model.DeployAccount, deployCfg map[string]string, displayName string) (bool, bool, error) {
	record := &model.DeployRecord{
		CertID:          cert.ID,
		DeployAccountID: account.ID,
		AccountName:     account.Name,
		TaskID:          task.ID,
		Status:          "success",
	}
	fallbackSM2, err := m.DeployContextWithSM2Fallback(ctx, cert, account, deployCfg)
	if ctx.Err() != nil {
		// 停止任务期间不做部署失败记录，避免把用户主动停止误报为部署失败。
		return false, false, errTaskStopped
	}
	if err != nil {
		record.Status = "failed"
		record.Message = truncate(i18n.EncodeError(err), 800)
		m.Store.AddLogKey("deploy", task.ID, "error", "log.deploy.failed", map[string]any{"node": displayName, "account": account.Name, "message": i18n.ErrorText(m.Locale(), err)})
		logger().Warn("部署失败", "task_id", task.ID, "cert_id", cert.ID, "account", account.Name, "node", displayName, "error", SafeError(err))
	} else if fallbackSM2 {
		// 目标不支持 SM2 双证书：只下发了 ECC/RSA 主证书，必须明确提示，
		// 避免用户误以为国密证书已经生效。
		record.Message = i18n.Encode("deploy.success_sm2_fallback", nil)
		m.Store.AddLogKey("deploy", task.ID, "warning", "log.deploy.sm2_fallback_ecc_only", map[string]any{"node": displayName, "account": account.Name})
	} else if cert.SM2Bundle != nil {
		// SM2 双证书还需要目标服务器上的 Nginx 启用国密模块并配置签名/加密证书，
		// 这里明确提示，避免部署静默成功但国密握手未生效。
		record.Message = i18n.Encode("deploy.success_sm2_warning", nil)
		m.Store.AddLogKey("deploy", task.ID, "warning", "log.deploy.sm2_nginx_required", map[string]any{"node": displayName, "account": account.Name})
	} else {
		record.Message = i18n.Encode("deploy.success", nil)
		m.Store.AddLogKey("deploy", task.ID, "success", "log.deploy.success", map[string]any{"node": displayName, "account": account.Name, "type": account.Type})
	}
	_ = m.Store.CreateDeployRecord(record)
	return err == nil, fallbackSM2, err
}

// executeTargetFlow 执行目标流程 Beta：
// 读取站点 → 按策略分组 → 逐组申请/复用证书 → 逐站点部署 → 汇总结果。
func (m *Manager) executeTargetFlow(ctx context.Context, run *taskRun, task *model.Task, pipeline []model.PipelineNode, opts RunOptions) error {
	if ctx == nil {
		ctx = context.Background()
	}
	applyNode, found := findPipelineNode(pipeline, model.PipelineApply)
	if !found {
		return i18n.E("task.error.apply_node_missing")
	}
	cfg := task.TargetFlow
	if len(cfg.Sources) == 0 {
		return i18n.E("task.error.target_flow_source_required")
	}
	locale := m.Locale()
	discovery, err := m.DiscoverTargetSitesWithDomains(ctx, cfg.Sources, cfg.SiteDomains, string(locale))
	if err != nil {
		return err
	}
	publicCA := applyNodeUsesPublicCA(task, applyNode)
	applyTargetSelection(discovery.Sites, cfg.Selection, publicCA, locale)
	applyDomainFilters(discovery.Sites, cfg.Selection, locale, &discovery.Warnings)
	recommendation := RecommendCertStrategy(discovery.Sites, cfg.Policy.MaxDomainsPerCert, publicCA, locale)
	policy := cfg.Policy
	if policy.Strategy == "" || policy.Strategy == model.StrategySmart {
		policy.Strategy = recommendation.Strategy
	}
	groups, buildWarnings, err := BuildCertGroups(discovery.Sites, policy, cfg.Overrides, publicCA, locale)
	if err != nil {
		return err
	}
	discovery.Warnings = append(discovery.Warnings, buildWarnings...)
	// 强制重签时必须跳过复用，否则每个证书组都会直接使用旧证书，
	// 申请节点里的 ForceIssue 判断也永远不会执行到。
	if !opts.ForceIssue {
		m.assignReusableCertificates(groups, task.RenewDays, m.targetFlowAllowedCAs(task, applyNode), applyNode.Config.NoKeyStorage || task.NoKeyStorage)
	}

	m.Store.AddLogKey("task", task.ID, "info", "log.task.target_flow_discovered", map[string]any{
		"sites":  countSelectedSites(discovery.Sites),
		"groups": len(groups),
	})
	for _, warning := range discovery.Warnings {
		m.Store.AddLogKey("task", task.ID, "warning", "log.task.target_flow_warning", map[string]any{"message": warning})
	}

	certs := make([]*model.Certificate, 0, len(groups))
	uniqueCerts := make(map[int64]bool, len(groups))
	deployErrors := make([]string, 0)
	deployed, failedSites, failedGroups, issuedCount := 0, 0, 0, 0

	// persistLinks 在停止时保留已经签发的证书关联，证书本身不删除。
	persistLinks := func() {
		certIDs := make([]int64, 0, len(uniqueCerts))
		for certID := range uniqueCerts {
			certIDs = append(certIDs, certID)
		}
		if len(certIDs) == 0 {
			return
		}
		if err := m.Store.ReplaceTaskCertificateLinks(task.ID, certIDs); err != nil {
			logger().Warn("保存目标流程证书关联失败", "task_id", task.ID, "error", err)
		}
	}

	for _, group := range groups {
		if ctx.Err() != nil {
			persistLinks()
			return errTaskStopped
		}
		m.Store.AddLogKey("task", task.ID, "info", "log.task.target_flow_group", map[string]any{
			"group":   group.Label,
			"domains": strings.Join(group.Domains, ", "),
			"sites":   len(group.Sites),
		})
		var cert *model.Certificate
		var issued bool
		// 双保险：即使调用方传入了 ReuseCertID，强制重签也不能复用旧证书。
		if !opts.ForceIssue && group.ReuseCertID > 0 {
			reused, getErr := m.Store.GetCertificate(group.ReuseCertID)
			if getErr == nil && reused != nil && certificateCoversDomains(reused.Domains, group.Domains) && !renewalDue(reused.NotBefore, reused.NotAfter, task.RenewDays) {
				cert = reused
				m.Store.AddLogKey("task", task.ID, "info", "log.task.target_flow_reused_cert", map[string]any{"group": group.Label, "cert": reused.ID})
			}
		}
		if cert == nil {
			var issueErr error
			var challenge *applyChallenge
			if task.FlowMode == model.FlowTargetHTTP01 {
				// HTTP-01 必须先建立域名到站点的映射，任何歧义都在下单前失败。
				plan, planErr := m.newHTTP01Challenge(task, group, cfg, locale)
				if planErr != nil {
					issueErr = planErr
				} else {
					challenge = &applyChallenge{Type: "http01", HTTP01: plan}
				}
			}
			if issueErr == nil {
				cert, issued, issueErr = m.runApplyForDomainsChallenge(ctx, task, applyNode, opts, group.Domains, challenge)
			}
			err = issueErr
			if err != nil {
				if errors.Is(err, errTaskStopped) || errors.Is(err, context.Canceled) || ctx.Err() != nil {
					persistLinks()
					return errTaskStopped
				}
				var stillPending *ZotrusStillPendingError
				if errors.As(err, &stillPending) {
					// 当前证书组的 DNS 验证尚未完成：保留已签发证书的关联，
					// 让任务进入 waiting_dns，由调度器继续处理剩余证书组。
					persistLinks()
					return err
				}
				var limited *RateLimitError
				if errors.As(err, &limited) {
					return err
				}
				failedGroups++
				deployErrors = append(deployErrors, group.Label+": "+truncate(i18n.ErrorText(locale, err), 200))
				m.Store.AddLogKey("task", task.ID, "error", "log.task.target_flow_group_failed", map[string]any{"group": group.Label, "message": i18n.ErrorText(locale, err)})
				continue
			}
			if issued {
				issuedCount++
			}
		}
		certs = append(certs, cert)
		uniqueCerts[cert.ID] = true
		groupDeployed, groupFailed, groupErrors, groupSM2Deployed := m.deployTargetGroup(ctx, task, cert, group, cfg.Sources, locale)
		if cert.SM2Bundle != nil && groupDeployed > 0 && groupSM2Deployed == 0 {
			// 目标都不支持 SM2 双证书，本次只部署了 ECC/RSA 主证书。
			discovery.Warnings = appendWarningOnce(discovery.Warnings, i18n.T(locale, "task.target_flow.sm2_fallback_ecc_only", nil))
		}
		if groupSM2Deployed > 0 {
			// 多个证书组可能共用同一 SM2 证书包，提示只需保留一条。
			discovery.Warnings = appendWarningOnce(discovery.Warnings, i18n.T(locale, "task.target_flow.sm2_nginx_required", nil))
		}
		if applyNode.Config.NoKeyStorage || task.NoKeyStorage {
			// 该证书组部署结束，释放仅存在于内存中的私钥。
			cert.KeyPEM = ""
		}
		if ctx.Err() != nil {
			persistLinks()
			return errTaskStopped
		}
		deployed += groupDeployed
		failedSites += groupFailed
		deployErrors = append(deployErrors, groupErrors...)
	}

	if ctx.Err() != nil {
		persistLinks()
		return errTaskStopped
	}
	now := time.Now().UTC()
	status := "success"
	messageKey := "task.message.target_flow_success"
	if task.FlowMode == model.FlowTargetHTTP01 {
		messageKey = "task.message.target_http01_success"
	}
	if issuedCount == 0 && len(certs) > 0 {
		messageKey = "task.message.target_flow_reused"
	}
	message := i18n.Encode(messageKey, map[string]any{"certs": len(uniqueCerts), "issued": issuedCount, "sites": deployed})
	if failedGroups > 0 || failedSites > 0 || len(certs) == 0 {
		status = "partial"
		if len(certs) == 0 {
			status = "failed"
		}
		detail := strings.Join(deployErrors, "; ")
		if detail == "" {
			detail = i18n.T(locale, "task.target_flow.no_error_detail", nil)
		}
		message = i18n.Encode("task.message.target_flow_partial", map[string]any{
			"certs": len(certs), "sites": deployed, "failed": failedGroups + failedSites, "message": truncate(detail, 600),
		})
	}
	certIDs := make([]int64, 0, len(uniqueCerts))
	for certID := range uniqueCerts {
		certIDs = append(certIDs, certID)
	}
	if err := m.Store.ReplaceTaskCertificateLinks(task.ID, certIDs); err != nil {
		logger().Warn("保存目标流程证书关联失败", "task_id", task.ID, "error", err)
	}
	next := m.targetFlowNextRun(task, certs, status != "success")
	primaryCertID := int64(0)
	if len(certs) > 0 {
		primaryCertID = certs[0].ID
	}
	applied, err := m.Store.FinishTaskRun(task.ID, status, message, &now, next, primaryCertID)
	if err != nil {
		return i18n.E("task.error.update_status_failed", "error", err.Error())
	}
	if !applied {
		return errTaskStopped
	}
	result := &model.TargetFlowResult{
		DiscoveredAt:  now,
		SiteCount:     countSelectedSites(discovery.Sites),
		GroupCount:    len(groups),
		CertCount:     len(uniqueCerts),
		DeployedCount: deployed,
		FailedCount:   failedGroups + failedSites,
		Warnings:      discovery.Warnings,
	}
	task.TargetFlow = cfg
	task.TargetFlow.LastResult = result
	if err := m.Store.UpdateTaskTargetFlow(task.ID, task.TargetFlow); err != nil {
		logger().Warn("保存目标流程执行摘要失败", "task_id", task.ID, "error", err)
	}
	logger().Info("目标流程任务完成", "task_id", task.ID, "status", status, "groups", len(groups), "certs", len(certs), "deployed", deployed)
	var primaryCert *model.Certificate
	if len(certs) > 0 {
		primaryCert = certs[0]
	}
	if ctx.Err() != nil {
		return errTaskStopped
	}
	if !run.beginNotify() {
		return errTaskStopped
	}
	m.notifyTaskResult(task, pipeline, primaryCert, status, message)
	return nil
}

// deployTargetGroup 将一个证书组部署到组内所有站点。
// 多值字段可以一次提交整组站点；单值字段则逐个站点部署，避免互相覆盖。
func (m *Manager) deployTargetGroup(ctx context.Context, task *model.Task, cert *model.Certificate, group model.CertGroup, sources []model.TargetSource, locale i18n.Locale) (int, int, []string, int) {
	byAccount := make(map[int64]map[string]string, len(sources))
	for _, source := range sources {
		byAccount[source.DeployAccountID] = source.DeployConfig
	}
	order := make([]int64, 0)
	bySiteAccount := make(map[int64][]model.TargetSite)
	for _, site := range group.Sites {
		if _, exists := bySiteAccount[site.AccountID]; !exists {
			order = append(order, site.AccountID)
		}
		bySiteAccount[site.AccountID] = append(bySiteAccount[site.AccountID], site)
	}
	deployed, failed, sm2Deployed := 0, 0, 0
	deployErrors := make([]string, 0)
	for _, accountID := range order {
		if ctx.Err() != nil {
			return deployed, failed, deployErrors, sm2Deployed
		}
		sites := bySiteAccount[accountID]
		account, err := m.Store.GetDeployAccount(accountID)
		if err != nil {
			failed += len(sites)
			deployErrors = append(deployErrors, i18n.Tf(locale, "deploy.error.config_missing_id", "id", accountID))
			continue
		}
		def, found := DeployTypeInfo(account.Type)
		if !found {
			failed += len(sites)
			deployErrors = append(deployErrors, account.Name+": "+i18n.T(locale, "api.error.deploy_type_unsupported", nil))
			continue
		}
		baseCfg := MergeDeployConfig(def, account.Config, byAccount[accountID])
		deployCfg := FilterDeployConfig(def, baseCfg)
		object, resolved := ResolveDeployObject(def, deployCfg)
		if !resolved || object.Singleton || strings.TrimSpace(object.Field) == "" {
			failed += len(sites)
			deployErrors = append(deployErrors, account.Name+": "+i18n.T(locale, "task.error.target_flow_plan_unsupported", map[string]any{"name": account.Name}))
			continue
		}
		fieldKey, multiple := object.Field, object.Multiple
		// plan 返回的 multiple 比 manifest 静态字段更准确。
		for _, site := range sites {
			if site.MultipleValues {
				multiple = true
				break
			}
		}
		if multiple && len(sites) > 1 {
			values := make([]string, 0, len(sites))
			for _, site := range sites {
				if strings.TrimSpace(site.Value) != "" {
					values = append(values, site.Value)
				}
			}
			unitCfg := cloneStringMap(deployCfg)
			unitCfg[fieldKey] = strings.Join(values, ",")
			okDeploy, fallbackSM2, deployErr := m.deployOne(ctx, task, cert, account, unitCfg, i18n.T(locale, "task.target_flow.deploy_node", map[string]any{"site": strings.Join(values, ", ")}))
			if ctx.Err() != nil {
				return deployed, failed, deployErrors, sm2Deployed
			}
			if okDeploy {
				deployed += len(sites)
				if cert.SM2Bundle != nil && !fallbackSM2 {
					sm2Deployed += len(sites)
				}
			} else {
				failed += len(sites)
				deployErrors = append(deployErrors, account.Name+": "+truncate(i18n.ErrorText(locale, deployErr), 200))
			}
			continue
		}
		for _, site := range sites {
			if ctx.Err() != nil {
				return deployed, failed, deployErrors, sm2Deployed
			}
			unitCfg := cloneStringMap(deployCfg)
			unitCfg[fieldKey] = site.Value
			okDeploy, fallbackSM2, deployErr := m.deployOne(ctx, task, cert, account, unitCfg, i18n.T(locale, "task.target_flow.deploy_node", map[string]any{"site": siteLabel(site)}))
			if ctx.Err() != nil {
				return deployed, failed, deployErrors, sm2Deployed
			}
			if okDeploy {
				deployed++
				if cert.SM2Bundle != nil && !fallbackSM2 {
					sm2Deployed++
				}
			} else {
				failed++
				deployErrors = append(deployErrors, account.Name+"/"+siteLabel(site)+": "+truncate(i18n.ErrorText(locale, deployErr), 200))
			}
		}
	}
	return deployed, failed, deployErrors, sm2Deployed
}

// targetFlowAllowedCAs 返回目标流程可复用的 CA 集合，避免任务切换 CA 后
// 仍然复用旧 CA 的证书。
func (m *Manager) targetFlowAllowedCAs(task *model.Task, node model.PipelineNode) map[string]bool {
	caValue := strings.TrimSpace(node.Config.CA)
	if caValue == "" {
		caValue = strings.TrimSpace(task.CA)
	}
	if caValue == "" {
		caValue, _ = m.Store.GetSetting("acme.ca")
	}
	if caValue == "" {
		caValue = "letsencrypt"
	}
	allowed := map[string]bool{caValue: true}
	if _, isPrivate := ParsePrivateCAValue(caValue); isPrivate {
		return allowed
	}
	poolID := m.CAPoolIDForTask(task, node.Config)
	if poolID <= 0 {
		return allowed
	}
	candidates, err := m.SelectCACandidates(poolID, false)
	if err != nil || len(candidates) == 0 {
		return allowed
	}
	for _, candidate := range candidates {
		allowed[candidate.Value] = true
	}
	return allowed
}

func applyNodeUsesPublicCA(task *model.Task, node model.PipelineNode) bool {
	caValue := strings.TrimSpace(node.Config.CA)
	if caValue == "" {
		caValue = strings.TrimSpace(task.CA)
	}
	if caValue == "" {
		return true
	}
	_, isPrivate := ParsePrivateCAValue(caValue)
	return !isPrivate
}

func cloneStringMap(src map[string]string) map[string]string {
	out := make(map[string]string, len(src)+1)
	for key, value := range src {
		out[key] = value
	}
	return out
}

// appendWarningOnce 追加一条目标流程提示；相同提示已存在时跳过，
// 避免同一任务中的多个证书组重复展示。
func appendWarningOnce(warnings []string, warning string) []string {
	if strings.TrimSpace(warning) == "" {
		return warnings
	}
	for _, existing := range warnings {
		if existing == warning {
			return warnings
		}
	}
	return append(warnings, warning)
}

func (m *Manager) targetFlowNextRun(task *model.Task, certs []*model.Certificate, failed bool) *time.Time {
	if !task.AutoRenew || !task.Enabled {
		return nil
	}
	var earliest *time.Time
	for _, cert := range certs {
		if cert == nil {
			continue
		}
		next := NextRenewTimeFor(cert.NotBefore, cert.NotAfter, task.RenewDays, true)
		if next == nil {
			continue
		}
		if earliest == nil || next.Before(*earliest) {
			earliest = next
		}
	}
	if failed || earliest == nil {
		retry := time.Now().UTC().Add(6 * time.Hour)
		if earliest == nil || retry.Before(*earliest) {
			earliest = &retry
		}
	}
	return earliest
}

func nodeName(node model.PipelineNode, current i18n.Locale) string {
	if node.Name != "" {
		return node.Name
	}
	switch node.Type {
	case model.PipelineApply:
		return i18n.T(current, "task.node.apply", nil)
	case model.PipelineDeploy:
		return i18n.T(current, "task.node.deploy", nil)
	default:
		return i18n.T(current, "task.node.notify", nil)
	}
}

// notifyTaskResult 根据通知节点的触发条件发送结果通知。
func (m *Manager) notifyTaskResult(task *model.Task, pipeline []model.PipelineNode, cert *model.Certificate, status, message string) {
	for _, node := range pipeline {
		if node.Type != model.PipelineNotify || !node.Enabled {
			continue
		}
		if !notifyMatches(node.Config.NotifyOn, status) {
			continue
		}
		m.sendTaskNotification(task, cert, status, message, node.Config.Subject, node.Config.NotifyChannels)
	}
}

func notifyMatches(rule, status string) bool {
	switch rule {
	case model.NotifySuccess:
		return status == "success"
	case model.NotifyFailure:
		return status == "failed" || status == "partial" || status == "rate_limited"
	default: // always
		return true
	}
}

func (m *Manager) sendTaskNotification(task *model.Task, cert *model.Certificate, status, message, customSubject string, channels []string) {
	current := m.Locale()
	rendered := i18n.Render(current, message)
	if status == "rate_limited" {
		subject := customSubject
		if subject == "" {
			subject = i18n.T(current, "email.task.rate_limited.subject", map[string]any{"name": task.Name})
		}
		body := i18n.Th(current, "email.task.rate_limited.body", map[string]any{
			"task":    task.Name,
			"domains": strings.Join(task.Domains, ", "),
			"message": rendered,
		})
		m.sendNotificationTo(subject, body, channels)
		return
	}
	if cert == nil {
		subject := customSubject
		if subject == "" {
			subject = i18n.T(current, "email.task.failed.subject", map[string]any{"name": task.Name})
		}
		body := i18n.Th(current, "email.task.failed.body", map[string]any{
			"task":    task.Name,
			"domains": strings.Join(task.Domains, ", "),
			"message": rendered,
		})
		m.sendNotificationTo(subject, body, channels)
		return
	}

	subject := customSubject
	if subject == "" {
		subject = i18n.T(current, "email.task.success.subject", map[string]any{"domain": cert.PrimaryDomain})
		if status == "partial" {
			subject = i18n.T(current, "email.task.partial.subject", map[string]any{"domain": cert.PrimaryDomain})
		}
	}
	body := i18n.Th(current, "email.task.success.body", map[string]any{
		"task":    task.Name,
		"domains": strings.Join(cert.Domains, ", "),
		"issuer":  cert.Issuer,
		"expires": cert.NotAfter.Local().Format("2006-01-02 15:04:05"),
		"days":    int(time.Until(cert.NotAfter).Hours() / 24),
		"status":  status,
		"message": rendered,
	})
	m.sendNotificationTo(subject, body, channels)
}

// privateCAChain 返回私有 CA 及其上级 CA 的 PEM 证书链。
func (m *Manager) privateCAChain(ca *model.PrivateCA) string {
	var builder strings.Builder
	current := ca
	visited := map[int64]bool{}
	for current != nil && !visited[current.ID] {
		visited[current.ID] = true
		if text := strings.TrimSpace(current.CertPEM); text != "" {
			// 与 ACME 服务端保持一致：fullchain 不包含自签名根证书。
			include := true
			if cert, err := parseFirstCertificate(text); err == nil && cert.CheckSignatureFrom(cert) == nil {
				include = false
			}
			if include {
				builder.WriteString(text)
				builder.WriteString("\n")
			}
		}
		if current.ParentID <= 0 {
			break
		}
		parent, err := m.Store.GetPrivateCA(current.ParentID)
		if err != nil {
			break
		}
		current = parent
	}
	return builder.String()
}

// loadCAEABSettings 读取指定 CA 独立保存的 EAB 凭据。
// 通用 ACME 上游的凭据保存在独立表中，内置 CA 仍使用设置项。
func (m *Manager) loadCAEABSettings(ca string) (string, string) {
	if id, ok := ParseACMECAValue(ca); ok {
		if record, err := m.Store.GetACMECA(id); err == nil {
			return record.EABKid, record.EABHMAC
		}
	}
	kid, _ := m.Store.GetSetting(CAEABKidSettingKey(ca))
	hmac, _ := m.Store.GetSecret(CAEABHMACSettingKey(ca))
	return kid, hmac
}

// NextRenewTime 计算下一次续期时间。
//
// 默认在到期前 renewDays 天续期。但短寿命证书（例如 CA 只签发 6 天有效期）
// 的寿命可能小于 renewDays，此时若直接按 renewDays 回推，目标时间会落在过去，
// 被钳制到“1 小时后”，从而变成每小时重复签发并迅速触发 CA 速率限制。
// 因此当提前量超过证书寿命时，改为在寿命的 2/3 处续期；同时保留最小 1 分钟的
// 钳制，避免已经过期的证书进入忙循环。
func NextRenewTime(notAfter time.Time, renewDays int, autoRenew bool) *time.Time {
	return NextRenewTimeFor(time.Now().UTC(), notAfter, renewDays, autoRenew)
}

// NextRenewTimeFor 使用证书的原始有效期计算下一次续期时间。
// 复用已有证书时必须使用 NotBefore..NotAfter 的完整寿命，否则每次复用
// 都会按“剩余寿命”重新回推，短寿命证书的续期时间会不断向后漂移。
func NextRenewTimeFor(notBefore, notAfter time.Time, renewDays int, autoRenew bool) *time.Time {
	if !autoRenew {
		return nil
	}
	if renewDays <= 0 {
		renewDays = 30
	}
	now := time.Now().UTC()
	lifetime := notAfter.Sub(notBefore)
	if lifetime <= 0 {
		lifetime = notAfter.Sub(now)
	}
	margin := time.Duration(renewDays) * 24 * time.Hour
	if margin >= lifetime {
		margin = lifetime / 3
	}
	target := notAfter.Add(-margin)
	limit := now.Add(time.Minute)
	if target.Before(limit) {
		target = limit
	}
	return &target
}
