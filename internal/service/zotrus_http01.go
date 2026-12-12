package service

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	acmeclient "lactssl/internal/acme/client"
	"lactssl/internal/acme/main"
	"lactssl/internal/acme/zotrus"
	"lactssl/internal/certcrypto"
	"lactssl/internal/i18n"
	"lactssl/internal/model"
)

// obtainZotrusHTTP01 使用独立的 zotrusacme 客户端完成零信 HTTP-01 签发。
// 普通证书按 SM2cerBot 的快速订单方式，在 newOrder 时同时提交 CSR 与
// identifier.challengeType=http-01，挑战通过后服务端直接签发，无需 finalize；
// SM2 订单同样在下单时提交三套 CSR。
func (m *Manager) obtainZotrusHTTP01(ctx context.Context, task *model.Task, caValue string, domains []string, keyType string, presenter acmeclient.HTTP01Provider, noKeyStorage bool) (*ACMEResult, *model.CertificateBundle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if task == nil {
		return nil, nil, i18n.E("task.error.not_found")
	}
	if len(domains) == 0 {
		return nil, nil, i18n.E("task.error.domains_empty")
	}
	// HTTP-01 无法验证通配符与 IP 标识符；在进入普通/SM2 分支之前统一拒绝。
	for _, domain := range domains {
		domain = strings.TrimSpace(domain)
		if strings.HasPrefix(domain, "*.") {
			return nil, nil, i18n.E("service.zotrus.wildcard_unsupported")
		}
		if net.ParseIP(domain) != nil {
			return nil, nil, i18n.E("service.zotrus.ip_unsupported")
		}
	}
	if presenter == nil {
		return nil, nil, i18n.E("task.error.http01_challenge_failed", "domain", domains[0], "error", "http-01 provider is nil")
	}
	if strings.EqualFold(strings.TrimSpace(keyType), "sm2") {
		if noKeyStorage {
			return nil, nil, i18n.E("service.sm2.no_key_storage_unsupported")
		}
		return m.obtainZotrusSM2HTTP01(ctx, task, caValue, domains, presenter)
	}

	_, ca, user, err := m.zotrusAccount(ctx, caValue)
	if err != nil {
		return nil, nil, err
	}
	certKeyType := certificateKeyType(keyType)

	privateKey, err := certcrypto.GeneratePrivateKey(certKeyType)
	if err != nil {
		return nil, nil, i18n.Wrap("service.zotrus.csr_failed", err, "error", err.Error())
	}
	csrDER, err := certcrypto.CreateCSR(privateKey, zotrusCSROptions(domains))
	if err != nil {
		return nil, nil, i18n.Wrap("service.zotrus.csr_failed", err, "error", err.Error())
	}
	keyPEM := string(certcrypto.PEMEncode(privateKey))

	// 零信快速订单：newOrder 同时提交 CSR 与 http-01 挑战类型，服务端在
	// 挑战通过后直接签发，客户端不再调用 finalize。
	sm2Client, err := zotrusacme.NewSM2ClientWithContext(ctx, caDirectoryURL(ca, certKeyType), user.key, user.reg.URI)
	if err != nil {
		return nil, nil, err
	}
	notBefore := time.Now().UTC()
	order, orderURL, err := sm2Client.NewOrderWithCSR(domains, zotrusacme.ChallengeHTTP01, csrDER, notBefore, notBefore.Add(90*24*time.Hour))
	if err != nil {
		return nil, nil, i18n.Wrap("service.zotrus.order_create_failed", err, "error", err.Error())
	}
	if strings.TrimSpace(orderURL) == "" {
		return nil, nil, i18n.E("service.zotrus.order_url_missing")
	}
	m.logZotrusApplying(task, ca)

	// authorization/challenge 资源仍由标准 ACME 客户端读取（GET 后 POST-as-GET）。
	client, err := zotrusacme.NewClient(ctx, caDirectoryURL(ca, certKeyType), user.key, user.reg.URI)
	if err != nil {
		return nil, nil, err
	}
	authzURLs := make([]string, 0, len(order.Authorizations))
	for _, raw := range order.Authorizations {
		authzURLs = append(authzURLs, zotrusacme.ResolveURL(orderURL, raw))
	}
	presented, challenges, err := m.prepareZotrusHTTP01(ctx, task, client, authzURLs, presenter)
	// 多域名时可能已经写入了部分验证文件，必须在判断错误之前注册清理。
	defer m.cleanupZotrusHTTP01(presenter, presented)
	if err != nil {
		return nil, nil, err
	}

	if err := m.submitZotrusHTTPChallenges(ctx, task, client, challenges); err != nil {
		return nil, nil, err
	}

	result, err := m.waitZotrusHTTP01Order(ctx, task, sm2Client, client, orderURL, domains, keyPEM)
	if err != nil {
		return nil, nil, err
	}
	return result, nil, nil
}

// obtainZotrusSM2HTTP01 使用零信 SM2 扩展订单完成 HTTP-01 签发。
func (m *Manager) obtainZotrusSM2HTTP01(ctx context.Context, task *model.Task, caValue string, domains []string, presenter acmeclient.HTTP01Provider) (*ACMEResult, *model.CertificateBundle, error) {
	email, ca, user, err := m.zotrusAccount(ctx, caValue)
	if err != nil {
		return nil, nil, err
	}
	eccKey, err := certcrypto.GeneratePrivateKey(certcrypto.EC256)
	if err != nil {
		return nil, nil, i18n.Wrap("service.zotrus.csr_failed", err, "error", err.Error())
	}
	eccCSR, err := certcrypto.CreateCSR(eccKey, zotrusCSROptions(domains))
	if err != nil {
		return nil, nil, i18n.Wrap("service.zotrus.csr_failed", err, "error", err.Error())
	}
	signKey, signKeyPEM, err := generateSM2Key()
	if err != nil {
		return nil, nil, i18n.Wrap("service.sm2.key_generate_failed", err, "error", err.Error())
	}
	signCSR, err := createSM2CSR(signKey, domains)
	if err != nil {
		return nil, nil, i18n.Wrap("service.sm2.csr_failed", err, "error", err.Error())
	}
	encKey, encKeyPEM, err := generateSM2Key()
	if err != nil {
		return nil, nil, i18n.Wrap("service.sm2.key_generate_failed", err, "error", err.Error())
	}
	encCSR, err := createSM2CSR(encKey, domains)
	if err != nil {
		return nil, nil, i18n.Wrap("service.sm2.csr_failed", err, "error", err.Error())
	}

	sm2Client, err := zotrusacme.NewSM2ClientWithContext(ctx, caDirectoryURL(ca, certcrypto.EC256), user.key, user.reg.URI)
	if err != nil {
		return nil, nil, err
	}
	notBefore := time.Now().UTC()
	orderResp, orderURL, err := sm2Client.NewOrder(domains, zotrusacme.ChallengeHTTP01, eccCSR, signCSR, encCSR, notBefore, notBefore.Add(90*24*time.Hour))
	if err != nil {
		return nil, nil, i18n.Wrap("service.sm2.order_create_failed", err, "error", err.Error())
	}
	if strings.TrimSpace(orderURL) == "" {
		return nil, nil, i18n.E("service.zotrus.order_url_missing")
	}
	acmeClient, err := zotrusacme.NewClient(ctx, caDirectoryURL(ca, certcrypto.EC256), user.key, user.reg.URI)
	if err != nil {
		return nil, nil, err
	}
	authzURLs := make([]string, 0, len(orderResp.Authorizations))
	for _, raw := range orderResp.Authorizations {
		authzURLs = append(authzURLs, zotrusacme.ResolveURL(orderURL, raw))
	}
	m.logZotrusApplying(task, ca)
	presented, challenges, err := m.prepareZotrusHTTP01(ctx, task, acmeClient, authzURLs, presenter)
	// 多域名时可能已经写入了部分验证文件，必须在判断错误之前注册清理。
	defer m.cleanupZotrusHTTP01(presenter, presented)
	if err != nil {
		return nil, nil, err
	}

	transient := &model.ZotrusOrder{
		TaskID:         task.ID,
		Domains:        append([]string(nil), domains...),
		KeyType:        "sm2",
		OrderURL:       orderURL,
		AccountURI:     user.reg.URI,
		FinalizeURL:    zotrusacme.ResolveURL(orderURL, orderResp.Finalize),
		CertificateURL: zotrusacme.ResolveURL(orderURL, orderResp.Certificate),
		KeyPEM:         string(certcrypto.PEMEncode(eccKey)),
		CSRDER:         base64.RawURLEncoding.EncodeToString(eccCSR),
		Challenges:     challenges,
		Status:         model.ZotrusOrderVerifying,
		SM2: &model.ZotrusSM2Order{
			SignKeyPEM:         signKeyPEM,
			SignCSRDER:         base64.RawURLEncoding.EncodeToString(signCSR),
			SignCertificateURL: zotrusacme.ResolveURL(orderURL, orderResp.CertificateSign),
			EncKeyPEM:          encKeyPEM,
			EncCSRDER:          base64.RawURLEncoding.EncodeToString(encCSR),
			EncCertificateURL:  zotrusacme.ResolveURL(orderURL, orderResp.CertificateEncrypt),
		},
	}
	return m.completeZotrusSM2Order(ctx, ca, email, transient)
}

func (m *Manager) zotrusAccount(ctx context.Context, caValue string) (string, CADef, *acmeUser, error) {
	email, _ := m.Store.GetSetting("acme.email")
	if strings.TrimSpace(email) == "" {
		return "", CADef{}, nil, i18n.E("task.error.acme_email_required")
	}
	ca, err := m.ResolveCA(caValue)
	if err != nil {
		return "", CADef{}, nil, err
	}
	eabKid, eabHMAC := m.loadCAEABSettings(ca.Value)
	_, user, err := m.newACMEClient(ctx, ca, email, certcrypto.EC256, nil, eabKid, eabHMAC)
	if err != nil {
		return "", CADef{}, nil, err
	}
	if user == nil || user.reg == nil || strings.TrimSpace(user.reg.URI) == "" {
		return "", CADef{}, nil, i18n.E("service.zotrus.account_missing")
	}
	return email, ca, user, nil
}

func (m *Manager) logZotrusApplying(task *model.Task, ca CADef) {
	label := ca.Value
	if localized := ca.Localized(m.Locale()).Label; localized != "" {
		label = localized
	}
	m.Store.AddExecutionLogKey("task", task.ID, "info", "log.task.applying_ca", map[string]any{
		"node": i18n.T(m.Locale(), "task.node.apply", nil),
		"ca":   label,
	})
}

// prepareZotrusHTTP01 为所有 authorization 写入 HTTP-01 文件。
func (m *Manager) prepareZotrusHTTP01(ctx context.Context, task *model.Task, client *zotrusacme.Client, authzURLs []string, presenter acmeclient.HTTP01Provider) ([]acmeclient.HTTP01Challenge, []model.ZotrusChallenge, error) {
	presented := make([]acmeclient.HTTP01Challenge, 0, len(authzURLs))
	challenges := make([]model.ZotrusChallenge, 0, len(authzURLs))
	for _, authzURL := range authzURLs {
		if ctx.Err() != nil {
			return presented, challenges, ctx.Err()
		}
		authz, err := client.Authorization(authzURL)
		if err != nil {
			return presented, challenges, i18n.Wrap("service.zotrus.authorization_get_failed", err, "error", err.Error())
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		var selected *zotrusacme.Challenge
		for index := range authz.Challenges {
			if strings.EqualFold(authz.Challenges[index].Type, zotrusacme.ChallengeHTTP01) {
				selected = &authz.Challenges[index]
				break
			}
		}
		if selected == nil {
			return presented, challenges, i18n.E("service.zotrus.http_challenge_missing", "domain", authz.Domain)
		}
		token, tokenPath, tokenType := selected.Token, selected.TokenPath, selected.TokenType
		if strings.TrimSpace(token) == "" || strings.TrimSpace(tokenPath) == "" {
			if resource, getErr := client.GetChallenge(selected.URL); getErr == nil {
				token, tokenPath, tokenType = mergeZotrusChallengeFields(token, tokenPath, tokenType, resource.Token, resource.TokenPath, resource.TokenType)
			} else {
				logger().Warn("零信 HTTP 挑战资源读取失败", "authz_url", authzURL, "challenge_url", selected.URL, "error", SafeError(getErr))
			}
		}
		token, tokenPath, tokenType, err = zotrusHTTP01Token(authz.Domain, token, tokenPath, tokenType)
		if err != nil {
			return presented, challenges, err
		}
		// 零信快速订单要求把服务端指定的 token 原样写入 tokenPath，
		// 不使用标准 ACME 的 keyAuthorization。
		content := token
		logger().Info("零信 HTTP 挑战材料",
			"task_id", task.ID,
			"domain", authz.Domain,
			"token_path", tokenPath,
			"token_type", tokenType,
			"challenge_status", selected.Status,
			"authz_status", authz.Status,
		)
		presentation := acmeclient.HTTP01Challenge{
			Domain:    authz.Domain,
			Token:     token,
			TokenPath: tokenPath,
			TokenType: tokenType,
			KeyAuth:   content,
		}
		presented = append(presented, presentation)
		if err := presenter.Present(ctx, presentation); err != nil {
			return presented, challenges, err
		}
		challenges = append(challenges, model.ZotrusChallenge{
			Domain:           authz.Domain,
			AuthorizationURL: authzURL,
			ChallengeURL:     selected.URL,
			Token:            token,
			TokenPath:        tokenPath,
			TokenType:        tokenType,
			Status:           firstNonEmpty(selected.Status, acme.StatusPending),
			Error:            selected.Error,
		})
	}
	return presented, challenges, nil
}

// zotrusHTTP01Token 校验零信 HTTP-01 挑战材料并返回文件内容。
// 零信快速订单必须提供 tokenPath，且验证文件内容固定为服务端下发的 token；
// 缺少 tokenPath 时本地回退到标准 ACME 路径服务端取不到文件，因此直接报错。
func zotrusHTTP01Token(domain, token, tokenPath, tokenType string) (string, string, string, error) {
	domain = strings.TrimSpace(domain)
	token = strings.TrimSpace(token)
	tokenPath = strings.TrimSpace(tokenPath)
	tokenType = strings.TrimSpace(tokenType)
	if token == "" || tokenPath == "" {
		return "", "", "", i18n.E("service.zotrus.token_missing", "domain", domain)
	}
	return token, tokenPath, tokenType, nil
}

func (m *Manager) cleanupZotrusHTTP01(presenter acmeclient.HTTP01Provider, presented []acmeclient.HTTP01Challenge) {
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for index := len(presented) - 1; index >= 0; index-- {
		_ = presenter.CleanUp(cleanupCtx, presented[index])
	}
}

func (m *Manager) submitZotrusHTTPChallenges(ctx context.Context, task *model.Task, client *zotrusacme.Client, challenges []model.ZotrusChallenge) error {
	for _, challenge := range challenges {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := client.SubmitChallenge(challenge.ChallengeURL); err != nil {
			// 零信在挑战已经进入处理中时会对重复提交返回 malformed，
			// 这属于正常状态，后续以订单状态为准。
			if zotrusChallengeAlreadyProcessing(err) {
				logger().Info("零信 HTTP 挑战已在处理中", "task_id", task.ID, "domain", challenge.Domain)
				continue
			}
			var problem *acme.ProblemDetails
			if errors.As(err, &problem) {
				switch problem.Type {
				case "urn:ietf:params:acme:error:accountDoesNotExist", "urn:ietf:params:acme:error:unauthorized":
					return i18n.Wrap("service.zotrus.challenge_failed", err, "error", problem.Error())
				}
			}
			logger().Warn("零信 HTTP 挑战提交失败", "task_id", task.ID, "domain", challenge.Domain, "error", SafeError(err))
		}
	}
	return nil
}

// zotrusChallengeAlreadyProcessing 判断零信返回的“挑战已在处理中”错误。
// 只有 malformed 且 detail 表明正在处理时才算正常，其他错误仍需告警。
func zotrusChallengeAlreadyProcessing(err error) bool {
	if err == nil {
		return false
	}
	var problem *acme.ProblemDetails
	if !errors.As(err, &problem) {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(problem.Type), "urn:ietf:params:acme:error:malformed") {
		return false
	}
	detail := strings.ToLower(problem.Detail)
	// 只接受明确的“已在处理中”短语，避免把普通 processing 过程错误当成正常。
	return strings.Contains(detail, "已在处理中") ||
		strings.Contains(detail, "already processing") ||
		strings.Contains(detail, "authorization must be pending")
}

// waitZotrusHTTP01Order 轮询零信快速订单，直到 valid 后直接下载 ECC 证书。
// 快速订单在 newOrder 时已提交 CSR，服务端签发后不再需要 finalize。
func (m *Manager) waitZotrusHTTP01Order(ctx context.Context, task *model.Task, sm2Client *zotrusacme.SM2Client, downloadClient *zotrusacme.Client, orderURL string, domains []string, keyPEM string) (*ACMEResult, error) {
	orderURL = strings.TrimSpace(orderURL)
	if orderURL == "" {
		return nil, i18n.E("service.zotrus.order_url_missing")
	}
	deadline := time.Now().Add(zotrusPollTimeout)
	lastStatus := ""
	attempt := 0
	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		attempt++
		current, err := sm2Client.FetchOrder(orderURL)
		if err != nil {
			return nil, i18n.Wrap("service.zotrus.order_poll_failed", err, "error", err.Error())
		}
		if current.Status != lastStatus {
			lastStatus = current.Status
			logger().Info("零信 HTTP 订单状态变化", "task_id", task.ID, "order_url", orderURL, "status", current.Status)
		} else if attempt%6 == 0 {
			logger().Info("等待零信 HTTP 订单验证", "task_id", task.ID, "order_url", orderURL, "status", current.Status)
		}
		certURL := zotrusacme.ResolveURL(orderURL, current.Certificate)
		switch current.Status {
		case acme.StatusValid:
			if certURL == "" {
				return nil, i18n.E("service.zotrus.certificate_missing")
			}
			return m.downloadZotrusCertificateResult(downloadClient, domains, keyPEM, certURL)
		case acme.StatusInvalid:
			message := zotrusProblemText(current.Error)
			if message == "" {
				message = current.Status
			}
			return nil, i18n.E("service.zotrus.order_invalid", "error", message)
		case acme.StatusReady:
			// 零信快速订单通常不经过 ready；若服务端已给出证书则直接下载，
			// 否则继续轮询等待服务端签发。
			if certURL != "" {
				return m.downloadZotrusCertificateResult(downloadClient, domains, keyPEM, certURL)
			}
		case acme.StatusPending, acme.StatusProcessing:
		default:
			return nil, i18n.E("service.zotrus.order_status_unexpected", "status", current.Status)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timeout waiting for zotrus HTTP-01 order %s", orderURL)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(zotrusPollInterval):
		}
	}
}
