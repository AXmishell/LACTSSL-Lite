package luaplugin

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/jlaffaye/ftp"
	glua "github.com/yuin/gopher-lua"

	"lactssl/internal/plugin/sdk/outbound"
)

type ftpUpload struct {
	remote string
	data   []byte
}

func ftpModule(L *glua.LState) *glua.LTable {
	module := L.NewTable()
	module.RawSetString("upload", L.NewFunction(safeFunction(func(L *glua.LState) int {
		table := L.CheckTable(1)
		if err := ftpUploadFiles(L, table); err != nil {
			return pushError(L, err)
		}
		L.Push(glua.LTrue)
		return 1
	})))
	return module
}

func ftpUploadFiles(L *glua.LState, table *glua.LTable) error {
	host := cfgString(L, table, "host", "")
	user := cfgString(L, table, "user", "")
	password := cfgString(L, table, "password", "")
	if host == "" || user == "" || password == "" {
		return fmt.Errorf("ftp host, user and password are required")
	}
	tlsMode := strings.ToLower(cfgString(L, table, "tls", "explicit"))
	port := cfgString(L, table, "port", "")
	if tlsMode == "implicit" && (port == "" || port == "21") {
		port = "990"
	} else if port == "" {
		port = "21"
	}
	ctx := L.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	var tlsConfig *tls.Config
	if tlsMode == "explicit" || tlsMode == "implicit" {
		tlsConfig = &tls.Config{
			ServerName:         host,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: cfgBool(table, "skip_verify"), // #nosec G402 -- 用户显式允许自签 FTP
		}
	}

	// 控制连接与被动模式数据连接都会经过该 dial 函数，因此两次拨号
	// 都由 outbound.DialSafe 解析目标并拦截元数据/保留网段，避免 DNS
	// 重绑定把连接引向云元数据地址。注意 jlaffaye/ftp 在设置了自定义
	// dial 函数后不会再自行包装 TLS：
	//   - implicit TLS：控制连接和数据连接都必须在这里返回 *tls.Conn；
	//   - explicit TLS：控制连接先保持明文，由库执行 AUTH TLS 后升级，
	//     后续数据连接仍需要在这里包装 TLS（与库的默认行为一致）。
	var dialCount int
	dialFunc := func(network, address string) (net.Conn, error) {
		conn, err := outbound.DialSafe(ctx, network, address)
		if err != nil {
			return nil, err
		}
		dialCount++
		if tlsConfig == nil {
			return conn, nil
		}
		if tlsMode == "implicit" || dialCount > 1 {
			tlsConn := tls.Client(conn, tlsConfig)
			if dialCount == 1 {
				// 控制连接按库默认行为立即握手，并受 ctx 的 20s 限制；
				// 数据连接保持惰性握手，兼容 proftpd/pureftpd。
				if err := tlsConn.HandshakeContext(ctx); err != nil {
					_ = conn.Close()
					return nil, err
				}
			}
			return tlsConn, nil
		}
		return conn, nil
	}
	options := []ftp.DialOption{
		ftp.DialWithTimeout(20 * time.Second),
		ftp.DialWithContext(ctx),
		ftp.DialWithDialFunc(dialFunc),
		// 保持库的默认值：优先 EPSV，且不信任服务器 PASV 回复中的 IP，
		// 避免服务器把数据连接指向任意第三方地址。
		ftp.DialWithDisabledEPSV(false),
		ftp.DialWithTrustPasvIP(false),
	}
	switch tlsMode {
	case "none":
	case "explicit":
		options = append(options, ftp.DialWithExplicitTLS(tlsConfig))
	case "implicit":
		options = append(options, ftp.DialWithTLS(tlsConfig))
	default:
		return fmt.Errorf("invalid ftp tls mode: %s", tlsMode)
	}
	client, err := ftp.Dial(net.JoinHostPort(host, port), options...)
	if err != nil {
		return fmt.Errorf("ftp connect failed: %w", err)
	}
	defer func() { _ = client.Quit() }()
	if err := client.Login(user, password); err != nil {
		return fmt.Errorf("ftp login failed: %w", err)
	}

	filesTable, ok := table.RawGetString("files").(*glua.LTable)
	if !ok {
		return fmt.Errorf("ftp files are required")
	}
	files := make([]ftpUpload, 0, filesTable.Len())
	for i := 1; i <= filesTable.Len(); i++ {
		item, ok := filesTable.RawGetInt(i).(*glua.LTable)
		if !ok {
			continue
		}
		remote, err := cleanRemotePath(cfgString(L, item, "remote", ""))
		if err != nil {
			return err
		}
		files = append(files, ftpUpload{remote: remote, data: []byte(cfgString(L, item, "content", ""))})
	}
	if len(files) == 0 {
		return fmt.Errorf("ftp files are empty")
	}
	return uploadFTPFilesAtomic(client, files)
}

func uploadFTPFilesAtomic(client *ftp.ServerConn, files []ftpUpload) error {
	suffix := strconv.FormatInt(time.Now().UnixNano(), 10)
	type prepared struct {
		ftpUpload
		tmp      string
		backup   string
		backedUp bool
	}
	items := make([]prepared, 0, len(files))
	cleanupTemps := func() {
		for _, item := range items {
			_ = client.Delete(item.tmp)
		}
	}
	for _, file := range files {
		ftpMkdirAll(client, path.Dir(file.remote))
		item := prepared{
			ftpUpload: file,
			tmp:       file.remote + ".lactssl.tmp." + suffix,
			backup:    file.remote + ".lactssl.bak." + suffix,
		}
		if err := client.Stor(item.tmp, bytes.NewReader(file.data)); err != nil {
			_ = client.Delete(item.tmp)
			cleanupTemps()
			return fmt.Errorf("remote create failed: %w", err)
		}
		items = append(items, item)
	}
	replaced := make([]prepared, 0, len(items))
	restore := func(item prepared) {
		if item.backedUp {
			_ = client.Delete(item.remote)
			if err := client.Rename(item.backup, item.remote); err != nil {
				_ = client.Delete(item.remote)
			}
			return
		}
		_ = client.Delete(item.remote)
	}
	rollback := func(current *prepared) {
		if current != nil {
			restore(*current)
		}
		for i := len(replaced) - 1; i >= 0; i-- {
			restore(replaced[i])
		}
		cleanupTemps()
	}
	for index := range items {
		item := &items[index]
		if err := client.Rename(item.remote, item.backup); err == nil {
			item.backedUp = true
		} else if _, statErr := client.FileSize(item.remote); statErr == nil {
			rollback(nil)
			return fmt.Errorf("remote rename failed: cannot back up existing file")
		}
		if err := client.Rename(item.tmp, item.remote); err != nil {
			rollback(item)
			return fmt.Errorf("remote rename failed: %w", err)
		}
		replaced = append(replaced, *item)
	}
	for _, item := range items {
		_ = client.Delete(item.backup)
	}
	return nil
}

func cleanRemotePath(remote string) (string, error) {
	remote = strings.TrimSpace(remote)
	if remote == "" {
		return "", fmt.Errorf("remote path is required")
	}
	if strings.ContainsAny(remote, "\x00\r\n") {
		return "", fmt.Errorf("invalid ftp path")
	}
	for _, part := range strings.Split(strings.ReplaceAll(remote, "\\", "/"), "/") {
		if part == ".." {
			return "", fmt.Errorf("invalid ftp path")
		}
	}
	cleaned := path.Clean(remote)
	if cleaned == "." || cleaned == "/" {
		return "", fmt.Errorf("remote path is required")
	}
	return cleaned, nil
}

func ftpMkdirAll(client *ftp.ServerConn, dir string) {
	dir = path.Clean(strings.TrimSpace(dir))
	if dir == "" || dir == "." || dir == "/" {
		return
	}
	current := ""
	if strings.HasPrefix(dir, "/") {
		current = "/"
	}
	for _, part := range strings.Split(strings.Trim(dir, "/"), "/") {
		if part == "" || part == "." {
			continue
		}
		switch current {
		case "":
			current = part
		case "/":
			current += part
		default:
			current += "/" + part
		}
		_ = client.MakeDir(current)
	}
}
