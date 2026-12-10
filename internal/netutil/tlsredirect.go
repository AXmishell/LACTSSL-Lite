package netutil

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// tlsPeekTimeout 是等待客户端发送首个字节的最长时间。TLS 客户端会在
	// 握手开始时立即发送 ClientHello，超时仍未发送的连接按不可用连接关闭。
	tlsPeekTimeout = 10 * time.Second
	// plainRedirectTimeout 是读取明文 HTTP 请求并写回重定向的截止时间。
	plainRedirectTimeout = 10 * time.Second
	// maxPlainHeaderBytes 限制明文请求头大小，避免重定向路径被超长头部拖垮。
	maxPlainHeaderBytes = 64 << 10
	// tlsHandshakeRecordType 是 TLS 握手记录（ClientHello）的首字节。
	tlsHandshakeRecordType = 0x16
)

// NewTLSRedirectListener 包装一个已建立的 TCP 监听器，使同一端口同时接受
// TLS 与明文 HTTP：
//   - 首字节为 TLS 握手记录（0x16）的连接原样交给 ServeTLS；
//   - 其余连接按明文 HTTP 读取，并返回 301/308 跳转到相同 Host 的 HTTPS 地址。
//
// 开启 HTTPS 后，浏览器仍通过 http:// 访问时会得到明确的跳转，而不是因为
// 把明文请求送进 TLS 握手而收到 ERR_CONNECTION_RESET。
func NewTLSRedirectListener(listener net.Listener) net.Listener {
	if listener == nil {
		return nil
	}
	l := &tlsRedirectListener{
		Listener: listener,
		tlsConns: make(chan net.Conn),
		done:     make(chan struct{}),
	}
	go l.acceptLoop()
	return l
}

type tlsRedirectListener struct {
	net.Listener
	tlsConns  chan net.Conn
	done      chan struct{}
	closeOnce sync.Once
	errMu     sync.Mutex
	err       error
}

func (l *tlsRedirectListener) acceptLoop() {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			l.fail(err)
			return
		}
		go l.classify(conn)
	}
}

func (l *tlsRedirectListener) classify(conn net.Conn) {
	reader := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(tlsPeekTimeout))
	first, err := reader.Peek(1)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		_ = conn.Close()
		return
	}
	if first[0] != tlsHandshakeRecordType {
		redirectPlainHTTP(conn, reader)
		return
	}
	select {
	case l.tlsConns <- &readerConn{Conn: conn, reader: reader}:
	case <-l.done:
		_ = conn.Close()
	}
}

func (l *tlsRedirectListener) fail(err error) {
	l.closeOnce.Do(func() {
		l.errMu.Lock()
		l.err = err
		l.errMu.Unlock()
		close(l.done)
	})
}

// Accept 只返回 TLS 连接；明文 HTTP 连接由 classify 直接回复重定向并关闭。
func (l *tlsRedirectListener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, l.acceptErr()
	default:
	}
	select {
	case conn := <-l.tlsConns:
		return conn, nil
	case <-l.done:
		return nil, l.acceptErr()
	}
}

func (l *tlsRedirectListener) Close() error {
	l.closeOnce.Do(func() {
		l.errMu.Lock()
		if l.err == nil {
			l.err = net.ErrClosed
		}
		l.errMu.Unlock()
		close(l.done)
	})
	return l.Listener.Close()
}

func (l *tlsRedirectListener) acceptErr() error {
	l.errMu.Lock()
	defer l.errMu.Unlock()
	if l.err == nil {
		return net.ErrClosed
	}
	return l.err
}

// readerConn 保留 bufio.Reader，确保协议嗅探读到的字节不会丢失。
type readerConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *readerConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

// redirectPlainHTTP 读取明文 HTTP 请求，并返回指向 HTTPS 的永久重定向。
func redirectPlainHTTP(conn net.Conn, reader *bufio.Reader) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(plainRedirectTimeout))
	req, err := http.ReadRequest(bufio.NewReader(&io.LimitedReader{R: reader, N: maxPlainHeaderBytes}))
	if err != nil {
		return
	}
	host := redirectHost(req)
	if host == "" {
		return
	}
	target := "https://" + host + req.URL.RequestURI()
	status := http.StatusMovedPermanently
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		// 非 GET/HEAD 使用 308，避免客户端把 POST 等请求降级成 GET。
		status = http.StatusPermanentRedirect
	}

	body := "Redirecting to " + target + "\n"
	var bodyReader io.Reader
	contentLength := int64(len(body))
	if req.Method == http.MethodHead {
		contentLength = 0
	} else {
		bodyReader = strings.NewReader(body)
	}
	var respBody io.ReadCloser = http.NoBody
	if bodyReader != nil {
		respBody = io.NopCloser(bodyReader)
	}
	resp := &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Location": {target}, "Content-Type": {"text/plain; charset=utf-8"}, "Cache-Control": {"no-store"}},
		Body:          respBody,
		ContentLength: contentLength,
		Close:         true,
	}
	_ = resp.Write(conn)
}

// redirectHost 从请求中提取可安全拼接到 Location 的 Host。
// 控制字符与路径分隔符会被拒绝，避免响应头注入。
func redirectHost(req *http.Request) string {
	host := strings.TrimSpace(req.Host)
	if host == "" && req.URL != nil {
		host = strings.TrimSpace(req.URL.Host)
	}
	if host == "" {
		return ""
	}
	for _, r := range host {
		if r <= 0x20 || r == 0x7f || r == '/' || r == '\\' || r == '@' {
			return ""
		}
	}
	return host
}
