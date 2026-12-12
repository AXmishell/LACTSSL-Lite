package api

import (
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lactssl/internal/db"
	"lactssl/internal/i18n"
	"lactssl/internal/model"
	"lactssl/internal/service"
	"lactssl/internal/store"
)

// TestTestMailFailureWritesNotifyLog 验证测试邮件失败时写入通知日志，
// 并保留请求来源 IP，覆盖 SMTP 不可达的真实网络路径。
func TestTestMailFailureWritesNotifyLog(t *testing.T) {
	gin.SetMode(gin.TestMode)
	st := openTestStore(t)
	if _, err := st.CreateUser("admin@example.com", "hash"); err != nil {
		t.Fatalf("创建测试账户失败: %v", err)
	}
	port := closedTCPPort(t)
	if err := st.SetSettings(map[string]string{
		"smtp.host": "127.0.0.1",
		"smtp.port": strconv.Itoa(port),
		"smtp.from": "noreply@example.com",
	}); err != nil {
		t.Fatalf("写入 SMTP 配置失败: %v", err)
	}
	s := New(st, nil, service.New(st), "entry", nil)

	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/settings/test-mail", strings.NewReader(`{"to":"admin@example.com"}`))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.RemoteAddr = "192.0.2.10:54321"

	s.testMail(c)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("testMail 状态码 = %d, want %d", recorder.Code, http.StatusBadRequest)
	}
	list, total, err := st.ListLogsFiltered(store.LogFilter{
		Category: model.LogCategoryOperation,
		Source:   "notify",
	}, 10, 0)
	if err != nil {
		t.Fatalf("查询通知日志失败: %v", err)
	}
	if total != 1 || len(list) != 1 {
		t.Fatalf("通知日志条数 = %d, want 1", total)
	}
	entry := list[0]
	if entry.Level != "error" {
		t.Fatalf("日志级别 = %q, want error", entry.Level)
	}
	if entry.IP != "192.0.2.10" {
		t.Fatalf("日志 IP = %q, want 192.0.2.10", entry.IP)
	}
	message := i18n.Render(i18n.Default, entry.Message)
	if !strings.Contains(message, "测试通知发送失败") || !strings.Contains(message, "mail") {
		t.Fatalf("日志内容 = %q, 缺少渠道或失败标记", message)
	}
}

// TestTestChannelFailureWritesNotifyLog 验证测试渠道失败时写入通知日志，
// 使用未注册渠道触发真实插件查找错误。
func TestTestChannelFailureWritesNotifyLog(t *testing.T) {
	gin.SetMode(gin.TestMode)
	st := openTestStore(t)
	s := New(st, nil, service.New(st), "entry", nil)

	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/settings/test-channel", strings.NewReader(`{"channel":"missing","config":{}}`))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Request.RemoteAddr = "192.0.2.11:54321"

	s.testChannel(c)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("testChannel 状态码 = %d, want %d", recorder.Code, http.StatusBadRequest)
	}
	list, total, err := st.ListLogsFiltered(store.LogFilter{
		Category: model.LogCategoryOperation,
		Source:   "notify",
	}, 10, 0)
	if err != nil {
		t.Fatalf("查询通知日志失败: %v", err)
	}
	if total != 1 || len(list) != 1 {
		t.Fatalf("通知日志条数 = %d, want 1", total)
	}
	entry := list[0]
	if entry.Level != "error" {
		t.Fatalf("日志级别 = %q, want error", entry.Level)
	}
	if entry.IP != "192.0.2.11" {
		t.Fatalf("日志 IP = %q, want 192.0.2.11", entry.IP)
	}
	message := i18n.Render(i18n.Default, entry.Message)
	if !strings.Contains(message, "测试通知发送失败") || !strings.Contains(message, "missing") {
		t.Fatalf("日志内容 = %q, 缺少渠道或失败标记", message)
	}
}

func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	conn, err := db.OpenWithOptions(db.Options{
		Path:         filepath.Join(t.TempDir(), "test.db"),
		EnsureSchema: true,
		CipherKey:    strings.Repeat("0", 64),
	})
	if err != nil {
		t.Fatalf("打开测试数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return store.New(conn, nil)
}

func closedTCPPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("申请测试端口失败: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatalf("释放测试端口失败: %v", err)
	}
	return port
}
