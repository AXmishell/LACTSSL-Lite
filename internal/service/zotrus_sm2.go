package service

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"net"
	"strings"
	"time"

	"lactssl/internal/acme/main"
	"lactssl/internal/acme/zotrus"
	"lactssl/internal/certcrypto"
	"lactssl/internal/i18n"
	"lactssl/internal/model"
)

// createZotrusSM2Order 创建一次零信 SM2 双证书订单，并复用任务下同域名的
// 未过期订单。目标流程 Beta 可能同时存在多个证书组订单，会使用 core 版本。
// 与标准证书不同，三个 CSR 在 newOrder 时一起提交，服务端在挑战完成后
// 直接签发 ECC、SM2 签名、SM2 加密三张证书，因此没有 finalize 阶段。
func (m *Manager) createZotrusSM2Order(ctx context.Context, task *model.Task, ca CADef, domains []string, email, eabKid, eabHMAC string) (*model.ZotrusOrder, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if task == nil || task.ID <= 0 {
		return nil, i18n.E("task.error.not_found")
	}

	// 重复运行任务时复用尚未过期的 SM2 快速订单，避免不断产生 pending 订单。
	// 旧版订单带非空 FinalizeURL，且挑战字段可能缺失，统一视为不兼容并重建。
	if existing, err := m.Store.GetZotrusOrderByTask(task.ID); err != nil {
		return nil, err
	} else if existing != nil {
		reusable := existing.SM2 != nil && zotrusOrderReusable(existing, domains, "sm2", time.Now())
		if reusable {
			return existing, nil
		}
		// 旧订单不再复用：先清理它写入的验证记录，避免删除订单后失去清理依据。
		m.cleanupZotrusOrderDNSRecords(existing)
		if err := m.Store.DeleteZotrusOrder(existing.ID); err != nil {
			return nil, err
		}
	}
	return m.createZotrusSM2OrderCore(ctx, task, ca, domains, email, eabKid, eabHMAC)
}

func (m *Manager) createZotrusSM2OrderCore(ctx context.Context, task *model.Task, ca CADef, domains []string, email, eabKid, eabHMAC string) (*model.ZotrusOrder, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if task == nil || task.ID <= 0 {
		return nil, i18n.E("task.error.not_found")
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

	// 账号仍然使用普通 ECC 账号；SM2 只影响证书密钥和 CSR。
	_, user, err := m.newACMEClient(ctx, ca, email, certcrypto.EC256, nil, eabKid, eabHMAC)
	if err != nil {
		return nil, err
	}
	if user == nil || user.reg == nil || strings.TrimSpace(user.reg.URI) == "" {
		return nil, i18n.E("service.zotrus.account_missing")
	}

	eccKey, err := certcrypto.GeneratePrivateKey(certcrypto.EC256)
	if err != nil {
		return nil, i18n.Wrap("service.zotrus.csr_failed", err, "error", err.Error())
	}
	eccCSR, err := certcrypto.CreateCSR(eccKey, zotrusCSROptions(domains))
	if err != nil {
		return nil, i18n.Wrap("service.zotrus.csr_failed", err, "error", err.Error())
	}

	signKey, signKeyPEM, err := generateSM2Key()
	if err != nil {
		return nil, i18n.Wrap("service.sm2.key_generate_failed", err, "error", err.Error())
	}
	signCSR, err := createSM2CSR(signKey, domains)
	if err != nil {
		return nil, i18n.Wrap("service.sm2.csr_failed", err, "error", err.Error())
	}
	encKey, encKeyPEM, err := generateSM2Key()
	if err != nil {
		return nil, i18n.Wrap("service.sm2.key_generate_failed", err, "error", err.Error())
	}
	encCSR, err := createSM2CSR(encKey, domains)
	if err != nil {
		return nil, i18n.Wrap("service.sm2.csr_failed", err, "error", err.Error())
	}

	client, err := zotrusacme.NewSM2ClientWithContext(ctx, caDirectoryURL(ca, certcrypto.EC256), user.key, user.reg.URI)
	if err != nil {
		return nil, err
	}
	notBefore := time.Now().UTC()
	orderResp, orderURL, err := client.NewOrder(domains, zotrusacme.ChallengeDNS01, eccCSR, signCSR, encCSR, notBefore, notBefore.Add(90*24*time.Hour))
	if err != nil {
		return nil, i18n.Wrap("service.sm2.order_create_failed", err, "error", err.Error())
	}
	if strings.TrimSpace(orderURL) == "" {
		return nil, i18n.E("service.zotrus.order_url_missing")
	}

	acmeClient, err := zotrusacme.NewClient(ctx, caDirectoryURL(ca, certcrypto.EC256), user.key, user.reg.URI)
	if err != nil {
		return nil, err
	}
	challenges := make([]model.ZotrusChallenge, 0, len(orderResp.Authorizations))
	for _, rawAuthzURL := range orderResp.Authorizations {
		authzURL := zotrusacme.ResolveURL(orderURL, rawAuthzURL)
		challenge, err := m.zotrusChallengeForAuthz(acmeClient, authzURL, domains)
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
		KeyType:    "sm2",
		OrderURL:   orderURL,
		AccountURI: user.reg.URI,
		// 快速订单不保存 finalize URL：这是新版订单的标记，旧版订单通常
		// 带非空 FinalizeURL，复用时据此判定为不兼容并重建。
		FinalizeURL:    "",
		CertificateURL: zotrusacme.ResolveURL(orderURL, orderResp.Certificate),
		KeyPEM:         string(certcrypto.PEMEncode(eccKey)),
		CSRDER:         base64.RawURLEncoding.EncodeToString(eccCSR),
		Challenges:     challenges,
		Status:         model.ZotrusOrderPending,
		SM2: &model.ZotrusSM2Order{
			SignKeyPEM:         signKeyPEM,
			SignCSRDER:         base64.RawURLEncoding.EncodeToString(signCSR),
			SignCertificateURL: zotrusacme.ResolveURL(orderURL, orderResp.CertificateSign),
			EncKeyPEM:          encKeyPEM,
			EncCSRDER:          base64.RawURLEncoding.EncodeToString(encCSR),
			EncCertificateURL:  zotrusacme.ResolveURL(orderURL, orderResp.CertificateEncrypt),
		},
	}
	if err := m.Store.CreateZotrusOrder(pending); err != nil {
		return nil, i18n.Wrap("service.zotrus.order_save_failed", err, "error", err.Error())
	}
	logger().Info("零信 SM2 订单已创建", "task_id", task.ID, "order_id", pending.ID, "order_url", orderURL, "challenges", len(challenges))
	return pending, nil
}

// completeZotrusSM2Order 在用户确认 DNS 记录后继续 SM2 订单。
// SM2 扩展订单没有 finalize：挑战全部通过后直接轮询到 valid，再下载三张证书。
func (m *Manager) completeZotrusSM2Order(ctx context.Context, ca CADef, email string, order *model.ZotrusOrder) (*ACMEResult, *model.CertificateBundle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if order == nil || order.SM2 == nil {
		return nil, nil, i18n.E("service.sm2.order_missing")
	}
	if err := m.ensureReusableZotrusOrder(order); err != nil {
		return nil, nil, err
	}
	user, err := m.loadACMEUser(ca.Value, email)
	if err != nil {
		return nil, nil, err
	}
	accountURI := strings.TrimSpace(order.AccountURI)
	if accountURI == "" {
		return nil, nil, i18n.E("service.zotrus.account_missing")
	}
	acmeClient, err := zotrusacme.NewClient(ctx, caDirectoryURL(ca, certcrypto.EC256), user.key, accountURI)
	if err != nil {
		return nil, nil, err
	}
	client, err := zotrusacme.NewSM2ClientWithContext(ctx, caDirectoryURL(ca, certcrypto.EC256), user.key, accountURI)
	if err != nil {
		return nil, nil, err
	}
	if err := m.updateZotrusOrderStatus(order, model.ZotrusOrderVerifying, order.CertificateURL, ""); err != nil {
		return nil, nil, err
	}
	if err := m.submitZotrusChallenges(acmeClient, order); err != nil {
		return nil, nil, err
	}

	deadline := time.Now().Add(zotrusPollTimeout)
	var lastStatus string
	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, nil, ctxErr
		}

		current, err := client.FetchOrder(order.OrderURL)
		if err != nil {
			return nil, nil, i18n.Wrap("service.zotrus.order_poll_failed", err, "error", err.Error())
		}
		if current.Status != lastStatus {
			lastStatus = current.Status
			logger().Info("零信 SM2 订单状态变化", "order_id", order.ID, "status", current.Status)
		}

		switch current.Status {
		case acme.StatusValid:
			return m.downloadZotrusSM2Bundle(ctx, acmeClient, ca, user, order, current.Certificate, current.CertificateSign, current.CertificateEncrypt)
		case acme.StatusReady:
			// SM2 订单在挑战通过后由服务端直接签发，不需要 finalize。
			// 只有本次轮询响应携带三张证书地址时才下载；newOrder 时保存的
			// 地址不能作为 ready 可下载的信号。
			if certURL, signURL, encURL, ok := zotrusSM2ReadyCertificateURLs(current); ok {
				return m.downloadZotrusSM2Bundle(ctx, acmeClient, ca, user, order, certURL, signURL, encURL)
			}
		case acme.StatusInvalid, acme.StatusExpired, acme.StatusDeactivated, acme.StatusRevoked:
			message := zotrusProblemText(current.Error)
			if message == "" {
				message = current.Status
			}
			_ = m.updateZotrusOrderStatus(order, model.ZotrusOrderFailed, "", message)
			return nil, nil, i18n.E("service.zotrus.order_invalid", "error", message)
		case acme.StatusPending, acme.StatusProcessing:
		default:
			return nil, nil, i18n.E("service.zotrus.order_status_unexpected", "status", current.Status)
		}

		if time.Now().After(deadline) {
			_ = m.updateZotrusOrderChallenges(order, model.ZotrusOrderPending, "")
			return nil, nil, zotrusOrderWaitTimeout(order, "zotrus SM2")
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(zotrusPollInterval):
		}
	}
}

// zotrusSM2ReadyCertificateURLs 返回 ready 状态下本次响应携带的证书地址。
// 只使用 current 中的字段，避免把 newOrder 时保存的地址误当成已签发。
func zotrusSM2ReadyCertificateURLs(current *zotrusacme.SM2Order) (certURL, signURL, encURL string, ok bool) {
	if current == nil {
		return "", "", "", false
	}
	certURL = strings.TrimSpace(current.Certificate)
	signURL = strings.TrimSpace(current.CertificateSign)
	encURL = strings.TrimSpace(current.CertificateEncrypt)
	if certURL == "" || signURL == "" || encURL == "" {
		return "", "", "", false
	}
	return certURL, signURL, encURL, true
}

// downloadZotrusSM2Bundle 下载 ECC 主证书和两张 SM2 证书，校验后组合成证书包。
func (m *Manager) downloadZotrusSM2Bundle(ctx context.Context, client *zotrusacme.Client, ca CADef, user *acmeUser, order *model.ZotrusOrder, certURL, signCertURL, encCertURL string) (*ACMEResult, *model.CertificateBundle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if order == nil || order.SM2 == nil {
		return nil, nil, i18n.E("service.sm2.order_missing")
	}
	certURL = zotrusacme.ResolveURL(order.OrderURL, firstNonEmpty(certURL, order.CertificateURL))
	signCertURL = zotrusacme.ResolveURL(order.OrderURL, firstNonEmpty(signCertURL, order.SM2.SignCertificateURL))
	encCertURL = zotrusacme.ResolveURL(order.OrderURL, firstNonEmpty(encCertURL, order.SM2.EncCertificateURL))
	eccResult, err := m.downloadZotrusCertificateResult(client, order.Domains, order.KeyPEM, certURL)
	if err != nil {
		return nil, nil, err
	}

	sm2Client, err := zotrusacme.NewSM2ClientWithContext(ctx, caDirectoryURL(ca, certcrypto.EC256), user.key, order.AccountURI)
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(signCertURL) == "" || strings.TrimSpace(encCertURL) == "" {
		return nil, nil, i18n.E("service.sm2.certificate_missing")
	}
	signLeaf, signChain, err := sm2Client.DownloadCertificate(signCertURL)
	if err != nil {
		return nil, nil, i18n.Wrap("service.sm2.download_failed", err, "error", err.Error())
	}
	encLeaf, encChain, err := sm2Client.DownloadCertificate(encCertURL)
	if err != nil {
		return nil, nil, i18n.Wrap("service.sm2.download_failed", err, "error", err.Error())
	}

	signKey, err := parseSM2PrivateKeyPEM([]byte(order.SM2.SignKeyPEM))
	if err != nil {
		return nil, nil, i18n.Wrap("service.sm2.key_parse_failed", err, "error", err.Error())
	}
	encKey, err := parseSM2PrivateKeyPEM([]byte(order.SM2.EncKeyPEM))
	if err != nil {
		return nil, nil, i18n.Wrap("service.sm2.key_parse_failed", err, "error", err.Error())
	}
	if err := validateSM2Certificate(signLeaf, order.Domains, &signKey.PublicKey); err != nil {
		return nil, nil, err
	}
	if err := validateSM2Certificate(encLeaf, order.Domains, &encKey.PublicKey); err != nil {
		return nil, nil, err
	}
	if err := validateSM2KeyUsage(signLeaf, true); err != nil {
		return nil, nil, err
	}
	if err := validateSM2KeyUsage(encLeaf, false); err != nil {
		return nil, nil, err
	}

	bundle := &model.CertificateBundle{
		BundleType:          "sm2-dual",
		SM2SignCertPEM:      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signLeaf.Raw})),
		SM2SignKeyPEM:       order.SM2.SignKeyPEM,
		SM2SignFullchainPEM: signChain,
		SM2EncCertPEM:       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: encLeaf.Raw})),
		SM2EncKeyPEM:        order.SM2.EncKeyPEM,
		SM2EncFullchainPEM:  encChain,
	}
	if err := m.updateZotrusOrderStatus(order, model.ZotrusOrderIssued, firstNonEmpty(certURL, order.CertificateURL), ""); err != nil {
		return nil, nil, err
	}
	return eccResult, bundle, nil
}

// validateSM2Bundle 在复用历史 SM2 证书前复核两张附加证书和私钥。
func validateSM2Bundle(bundle *model.CertificateBundle, domains []string) error {
	signLeaf, err := parseSM2CertificatePEM([]byte(bundle.SM2SignFullchainPEM))
	if err != nil {
		return err
	}
	encLeaf, err := parseSM2CertificatePEM([]byte(bundle.SM2EncFullchainPEM))
	if err != nil {
		return err
	}
	signKey, err := parseSM2PrivateKeyPEM([]byte(bundle.SM2SignKeyPEM))
	if err != nil {
		return err
	}
	encKey, err := parseSM2PrivateKeyPEM([]byte(bundle.SM2EncKeyPEM))
	if err != nil {
		return err
	}
	if err := validateSM2Certificate(signLeaf, domains, &signKey.PublicKey); err != nil {
		return err
	}
	if err := validateSM2Certificate(encLeaf, domains, &encKey.PublicKey); err != nil {
		return err
	}
	if err := validateSM2KeyUsage(signLeaf, true); err != nil {
		return err
	}
	return validateSM2KeyUsage(encLeaf, false)
}
