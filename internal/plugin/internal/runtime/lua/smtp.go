package luaplugin

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"mime"
	"mime/multipart"
	"net"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	glua "github.com/yuin/gopher-lua"

	"lactssl/internal/plugin/sdk/outbound"
)

func smtpModule(L *glua.LState) *glua.LTable {
	module := L.NewTable()
	module.RawSetString("send_cert", L.NewFunction(safeFunction(func(L *glua.LState) int {
		table := L.CheckTable(1)
		if err := smtpSendCert(L, table); err != nil {
			return pushError(L, err)
		}
		L.Push(glua.LTrue)
		return 1
	})))
	return module
}

func smtpSendCert(L *glua.LState, table *glua.LTable) error {
	host := cfgString(L, table, "host", "")
	from := cfgString(L, table, "from", "")
	to := cfgString(L, table, "to", "")
	if host == "" || from == "" {
		return fmt.Errorf("smtp host and from are required")
	}
	recipients := splitList(to)
	if len(recipients) == 0 {
		return fmt.Errorf("smtp recipients are empty")
	}
	port := cfgInt(L, table, "port", 465)
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid smtp port")
	}
	tlsMode := strings.ToLower(cfgString(L, table, "tls", "tls"))
	switch tlsMode {
	case "none", "starttls", "tls":
	default:
		return fmt.Errorf("invalid smtp tls mode: %s", tlsMode)
	}
	certTable, ok := table.RawGetString("certificate").(*glua.LTable)
	if !ok || certTable == nil {
		return fmt.Errorf("smtp certificate is required")
	}
	cert := smtpCertificate{
		Domain:       cfgString(L, certTable, "domain", ""),
		Domains:      tableStringSlice(L, certTable, "domains"),
		CertPEM:      cfgString(L, certTable, "cert_pem", ""),
		FullchainPEM: cfgString(L, certTable, "fullchain_pem", ""),
		KeyPEM:       cfgString(L, certTable, "key_pem", ""),
		NotAfter:     cfgString(L, certTable, "not_after", ""),
	}
	subject := cfgString(L, table, "subject", "")
	if subject == "" {
		subject = "证书：" + firstDomain(cert)
	}
	archive, filename, err := buildCertificateArchive(cert)
	if err != nil {
		return err
	}
	message, err := buildCertificateMessage(from, recipients, subject, cert, filename, archive)
	if err != nil {
		return err
	}

	address := net.JoinHostPort(host, strconv.Itoa(port))
	baseCtx := L.Context()
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	// 保留原有的 15s 连接超时与 60s 整体超时。
	ctx, cancel := context.WithTimeout(baseCtx, 60*time.Second)
	defer cancel()
	connectCtx, connectCancel := context.WithTimeout(ctx, 15*time.Second)
	conn, err := outbound.DialSafe(connectCtx, "tcp", address)
	connectCancel()
	if err != nil {
		return fmt.Errorf("smtp connect failed: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	defer func() { _ = conn.Close() }()
	if tlsMode == "tls" {
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName:         host,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: cfgBool(table, "skip_verify"), // #nosec G402 -- 用户显式允许自签 SMTP
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("smtp tls handshake failed: %w", err)
		}
		conn = tlsConn
	}
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("smtp connect failed: %w", err)
	}
	defer client.Close()
	if tlsMode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return fmt.Errorf("smtp server does not support STARTTLS")
		}
		if err := client.StartTLS(&tls.Config{
			ServerName:         host,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: cfgBool(table, "skip_verify"), // #nosec G402
		}); err != nil {
			return fmt.Errorf("smtp starttls failed: %w", err)
		}
	}
	if user := cfgString(L, table, "user", ""); user != "" {
		if err := client.Auth(smtp.PlainAuth("", user, cfgString(L, table, "password", ""), host)); err != nil {
			return fmt.Errorf("smtp auth failed: %w", err)
		}
	}
	if err := client.Mail(extractMailAddress(from)); err != nil {
		return fmt.Errorf("smtp send failed: %w", err)
	}
	for _, recipient := range recipients {
		if err := client.Rcpt(extractMailAddress(recipient)); err != nil {
			return fmt.Errorf("smtp send failed: %w", err)
		}
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp send failed: %w", err)
	}
	if _, err := writer.Write(message); err != nil {
		return fmt.Errorf("smtp send failed: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("smtp send failed: %w", err)
	}
	if err := client.Quit(); err != nil {
		return fmt.Errorf("smtp send failed: %w", err)
	}
	return nil
}

type smtpCertificate struct {
	Domain       string
	Domains      []string
	CertPEM      string
	FullchainPEM string
	KeyPEM       string
	NotAfter     string
}

func splitList(value string) []string {
	parts := strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == ' ' || r == '\t'
	})
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func tableStringSlice(L *glua.LState, table *glua.LTable, key string) []string {
	if table == nil {
		return nil
	}
	value, ok := table.RawGetString(key).(*glua.LTable)
	if !ok {
		return nil
	}
	out := make([]string, 0, value.Len())
	for i := 1; i <= value.Len(); i++ {
		if text := strings.TrimSpace(value.RawGetInt(i).String()); text != "" {
			out = append(out, text)
		}
	}
	return out
}

func firstDomain(cert smtpCertificate) string {
	if strings.TrimSpace(cert.Domain) != "" {
		return strings.TrimSpace(cert.Domain)
	}
	if len(cert.Domains) > 0 {
		return strings.TrimSpace(cert.Domains[0])
	}
	return ""
}

func buildCertificateArchive(cert smtpCertificate) ([]byte, string, error) {
	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	files := []struct {
		name string
		data string
	}{
		{"cert.pem", cert.CertPEM},
		{"fullchain.pem", cert.FullchainPEM},
		{"privkey.pem", cert.KeyPEM},
		{"chain.pem", chainPEM(cert.FullchainPEM)},
	}
	for _, file := range files {
		if strings.TrimSpace(file.data) == "" {
			continue
		}
		entry, err := archive.Create(file.name)
		if err != nil {
			return nil, "", err
		}
		if _, err := entry.Write([]byte(file.data)); err != nil {
			return nil, "", err
		}
	}
	if err := archive.Close(); err != nil {
		return nil, "", err
	}
	domain := firstDomain(cert)
	if domain == "" {
		domain = "certificate"
	}
	domain = strings.NewReplacer(`"`, "", "\r", "", "\n", "").Replace(domain)
	return buffer.Bytes(), "cert-" + domain + ".zip", nil
}

func buildCertificateMessage(from string, recipients []string, subject string, cert smtpCertificate, filename string, archive []byte) ([]byte, error) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	textHeader := textproto.MIMEHeader{}
	textHeader.Set("Content-Type", "text/plain; charset=UTF-8")
	textHeader.Set("Content-Transfer-Encoding", "base64")
	textPart, err := writer.CreatePart(textHeader)
	if err != nil {
		return nil, err
	}
	text := fmt.Sprintf("证书已部署完成。\n\n主域名：%s\n全部域名：%s\n有效期至：%s\n",
		firstDomain(cert), strings.Join(cert.Domains, ", "), cert.NotAfter)
	if _, err := textPart.Write([]byte(base64.StdEncoding.EncodeToString([]byte(text)))); err != nil {
		return nil, err
	}
	attachmentHeader := textproto.MIMEHeader{}
	attachmentHeader.Set("Content-Type", "application/zip")
	attachmentHeader.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	attachmentHeader.Set("Content-Transfer-Encoding", "base64")
	attachmentPart, err := writer.CreatePart(attachmentHeader)
	if err != nil {
		return nil, err
	}
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(archive)))
	base64.StdEncoding.Encode(encoded, archive)
	for len(encoded) > 76 {
		if _, err := attachmentPart.Write(encoded[:76]); err != nil {
			return nil, err
		}
		if _, err := attachmentPart.Write([]byte("\r\n")); err != nil {
			return nil, err
		}
		encoded = encoded[76:]
	}
	if len(encoded) > 0 {
		if _, err := attachmentPart.Write(encoded); err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	var message bytes.Buffer
	fmt.Fprintf(&message, "From: %s\r\n", sanitizeMailHeader(from))
	fmt.Fprintf(&message, "To: %s\r\n", sanitizeMailHeader(strings.Join(recipients, ", ")))
	fmt.Fprintf(&message, "Subject: %s\r\n", mime.BEncoding.Encode("UTF-8", sanitizeMailHeader(subject)))
	fmt.Fprintf(&message, "Date: %s\r\n", time.Now().Format(time.RFC1123Z))
	fmt.Fprintf(&message, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&message, "Content-Type: multipart/mixed; boundary=%q\r\n\r\n", writer.Boundary())
	message.Write(body.Bytes())
	return message.Bytes(), nil
}

func sanitizeMailHeader(value string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(value)
}

func extractMailAddress(value string) string {
	value = sanitizeMailHeader(value)
	if start := strings.LastIndex(value, "<"); start >= 0 {
		if end := strings.Index(value[start:], ">"); end > 0 {
			return strings.TrimSpace(value[start+1 : start+end])
		}
	}
	return strings.TrimSpace(value)
}
