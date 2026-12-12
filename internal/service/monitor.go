package service

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"lactssl/internal/i18n"
	"lactssl/internal/model"
)

// CheckMonitor 检测一个站点证书并更新状态。
func (m *Manager) CheckMonitor(monitorID int64) error {
	if _, loaded := m.monitorRunning.LoadOrStore(monitorID, true); loaded {
		// 同一监控项已有检查在途，直接跳过，避免重复通知与并发外拨。
		return nil
	}
	defer m.monitorRunning.Delete(monitorID)
	monitor, err := m.Store.GetMonitor(monitorID)
	if err != nil {
		return i18n.E("monitor.error.not_found", "error", err.Error())
	}

	now := time.Now().UTC()
	interval := monitor.IntervalHour
	if interval <= 0 {
		interval = 24
	}
	next := now.Add(time.Duration(interval) * time.Hour)

	cert, chain, state, remoteAddr, checkErr := fetchCertificate(monitor.Target, monitor.AllowInternal)
	status := "valid"
	message := ""
	issuer := ""
	var expires *time.Time
	// 连接/信任元数据默认视为通过，只有实际校验失败时才置为 false。
	hostnameOK, hostnameErr := true, ""
	chainChecked, chainOK, chainErr := false, true, ""
	var certPEM, certMeta string

	if checkErr != nil {
		status = "error"
		message = i18n.EncodeError(checkErr)
		next = now.Add(time.Hour)
		logger().Warn("证书监控失败", "monitor_id", monitor.ID, "target", monitor.Target, "error", SafeError(checkErr))
	} else {
		issuer = cert.Issuer.CommonName
		if issuer == "" && len(cert.Issuer.Organization) > 0 {
			issuer = cert.Issuer.Organization[0]
		}
		expiry := cert.NotAfter
		expires = &expiry
		days := int(time.Until(expiry).Hours() / 24)
		if now.After(expiry) {
			status = "expired"
			message = i18n.Encode("monitor.message.expired", map[string]any{"date": expiry.Local().Format("2006-01-02")})
		} else if now.Before(cert.NotBefore) {
			status = "error"
			message = i18n.Encode("monitor.message.not_yet_valid", map[string]any{"time": cert.NotBefore.Local().Format("2006-01-02 15:04")})
		} else if days <= 30 {
			status = "expiring"
			message = i18n.Encode("monitor.message.expiring", map[string]any{"days": days})
		} else {
			message = i18n.Encode("monitor.message.valid", map[string]any{"days": days})
		}
		host, _, _ := parseTarget(monitor.Target)
		if host != "" {
			if err := cert.VerifyHostname(host); err != nil {
				hostnameOK = false
				hostnameErr = err.Error()
				status = "error"
				message = i18n.Encode("monitor.message.hostname_failed", map[string]any{
					"message": i18n.Render(m.Locale(), message),
					"error":   err.Error(),
				})
			} else if status != "expired" && status != "error" {
				// 除了主机名匹配，还必须校验证书链是否受信任，避免链路上的中间人
				// 用自签证书伪造“正常”状态、掩盖真实证书问题。
				// 证书过期/未生效时不会走到这里，详情页需要区分“未校验”与“校验通过”。
				chainChecked = true
				if err := verifyPeerChainWithRoots(cert, chain, host, m.TrustedRoots()); err != nil {
					chainOK = false
					chainErr = err.Error()
					status = "error"
					message = i18n.Encode("monitor.message.trust_failed", map[string]any{
						"message": i18n.Render(m.Locale(), message),
						"error":   err.Error(),
					})
				}
			}
		}
		// 只有完成 TLS 握手（即使主机名/链校验失败）才写快照。
		// 编码或序列化失败不影响本次检查结果，以空快照交给存储层保留旧值。
		if state != nil {
			if snapshotPEM, pemErr := encodePeerCertificatesPEM(state.PeerCertificates); pemErr != nil {
				logger().Warn("编码监控证书快照失败", "monitor_id", monitor.ID, "target", monitor.Target, "error", SafeError(pemErr))
			} else {
				meta := model.MonitorCertMeta{
					TLSVersion:    tls.VersionName(state.Version),
					CipherSuite:   tls.CipherSuiteName(state.CipherSuite),
					ALPN:          state.NegotiatedProtocol,
					RemoteAddr:    remoteAddr,
					ServerName:    host,
					ChainChecked:  chainChecked,
					ChainOK:       chainOK,
					ChainError:    chainErr,
					HostnameOK:    hostnameOK,
					HostnameError: hostnameErr,
					SnapshotAt:    now,
				}
				metaBytes, metaErr := json.Marshal(meta)
				if metaErr != nil {
					logger().Warn("序列化监控证书快照失败", "monitor_id", monitor.ID, "target", monitor.Target, "error", SafeError(metaErr))
				} else {
					certPEM = snapshotPEM
					certMeta = string(metaBytes)
				}
			}
		}
	}

	if err := m.Store.UpdateMonitorResult(monitor.ID, status, message, issuer, expires, &now, &next, certPEM, certMeta); err != nil {
		return err
	}
	level := "info"
	if status == "error" || status == "expired" || status == "expiring" {
		level = "warning"
	}
	m.Store.AddExecutionLogKey("monitor", monitor.ID, level, "log.monitor.result", map[string]any{
		"name": monitor.Name, "target": monitor.Target, "message": i18n.Render(m.Locale(), message),
	})

	if monitor.Status != status && (status == "expiring" || status == "expired" || status == "error") {
		m.notifyMonitor(monitor, status, message, expires)
	}
	return checkErr
}

func fetchCertificate(target string, allowInternal bool) (*x509.Certificate, []*x509.Certificate, *tls.ConnectionState, string, error) {
	host, port, err := parseTarget(target)
	if err != nil {
		return nil, nil, nil, "", err
	}
	if host == "" {
		return nil, nil, nil, "", i18n.E("monitor.error.target_unresolvable")
	}
	addr := net.JoinHostPort(host, port)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// 未获得内网监控授权时，在拨号阶段按最终解析出的 IP 再做一次公网校验：
	// 即使创建时域名解析到公网、检查时切换到内网，也无法连接。
	dial := dialPublic
	if allowInternal {
		dial = dialSafe
	}
	raw, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, nil, "", i18n.E("monitor.error.connect_failed", "address", addr, "error", SafeError(err))
	}
	conn := tls.Client(raw, &tls.Config{
		ServerName: host,
		// 这里仍跳过握手阶段的链校验，以便读取已过期/自签证书的到期时间；
		// 调用方随后会单独执行 verifyPeerChain 并报告不受信任状态。
		InsecureSkipVerify: true, // #nosec G402 -- 先跳过链校验读取过期/自签证书，随后由 verifyPeerChain 单独校验
		MinVersion:         tls.VersionTLS12,
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, nil, nil, "", i18n.E("monitor.error.connect_failed", "address", addr, "error", SafeError(err))
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, nil, nil, "", i18n.E("monitor.error.no_cert")
	}
	// 返回 state 值拷贝与远端地址；连接随后关闭，调用方不会再持有 conn。
	remoteAddr := conn.RemoteAddr().String()
	return state.PeerCertificates[0], state.PeerCertificates[1:], &state, remoteAddr, nil
}

// encodePeerCertificatesPEM 把服务端下发的证书编码为只含 CERTIFICATE 块的 PEM。
// 参照 chain.go 的大小与数量上限，避免异常服务端占用过多内存。
func encodePeerCertificatesPEM(certs []*x509.Certificate) (string, error) {
	if len(certs) == 0 {
		return "", fmt.Errorf("no peer certificates")
	}
	if len(certs) > maxChainCertificates {
		certs = certs[:maxChainCertificates]
	}
	var out strings.Builder
	for _, cert := range certs {
		if cert == nil {
			continue
		}
		block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
		if out.Len()+len(block) > maxChainPEMBytes {
			return "", fmt.Errorf("certificate snapshot exceeds %d bytes", maxChainPEMBytes)
		}
		out.Write(block)
	}
	if out.Len() == 0 {
		return "", fmt.Errorf("no peer certificates")
	}
	return out.String(), nil
}

// verifyPeerChain 使用系统根证书校验目标证书链，单独报告不受信任/链不完整问题。
func verifyPeerChain(cert *x509.Certificate, chain []*x509.Certificate, host string) error {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	return verifyPeerChainWithRoots(cert, chain, host, roots)
}

// verifyPeerChainWithRoots 使用调用方提供的根证书池校验目标证书链。
// 监控会把管理员导入的内部 CA 与私有 CA 一起传入。
func verifyPeerChainWithRoots(cert *x509.Certificate, chain []*x509.Certificate, host string, roots *x509.CertPool) error {
	if roots == nil {
		roots = x509.NewCertPool()
	}
	intermediates := x509.NewCertPool()
	for _, item := range chain {
		intermediates.AddCert(item)
	}
	_, err := cert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		DNSName:       host,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err
}

func parseTarget(target string) (string, string, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", "", i18n.E("monitor.error.target_empty")
	}
	if strings.Contains(target, "://") {
		u, err := url.Parse(target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return "", "", i18n.E("monitor.error.target_invalid")
		}
		port := u.Port()
		if port == "" {
			port = "443"
		}
		return u.Hostname(), port, nil
	}
	if host, port, err := net.SplitHostPort(target); err == nil {
		return host, port, nil
	}
	return target, "443", nil
}

func (m *Manager) notifyMonitor(monitor *model.Monitor, status, message string, expires *time.Time) {
	current := m.Locale()
	subject := i18n.T(current, "email.monitor.subject", map[string]any{"name": monitor.Name})
	expiry := i18n.T(current, "common.unknown", nil)
	if expires != nil {
		expiry = expires.Local().Format("2006-01-02 15:04:05")
	}
	body := i18n.Th(current, "email.monitor.body", map[string]any{
		"name":    monitor.Name,
		"target":  monitor.Target,
		"status":  status,
		"expires": expiry,
		"message": i18n.Render(current, message),
	})
	m.sendNotification(subject, body)
}
