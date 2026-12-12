package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"lactssl/internal/model"
	"lactssl/internal/service"
	"lactssl/internal/store"
)

func TestAddLogCapturesActorAndRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	st := openTestStore(t)
	user, err := st.CreateUser("admin@example.com", "hash")
	if err != nil {
		t.Fatalf("创建测试账户失败: %v", err)
	}
	s := New(st, nil, service.New(st), "entry", nil)

	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/logs", nil)
	c.Request.RemoteAddr = "198.51.100.7:12345"
	c.Set("user", user)
	c.Set(requestIDKey, "req-9")

	s.addLog(c, "task", 42, "success", "log.task.issued", nil)

	list, total, err := st.ListLogsFiltered(store.LogFilter{
		Category: model.LogCategoryOperation,
		Source:   "task",
	}, 10, 0)
	if err != nil {
		t.Fatalf("查询操作日志失败: %v", err)
	}
	if total != 1 || len(list) != 1 {
		t.Fatalf("操作日志条数 = %d, want 1", total)
	}
	entry := list[0]
	if entry.ActorID != user.ID || entry.ActorType != "user" {
		t.Fatalf("操作者字段 = %q/%d, want user/%d", entry.ActorType, entry.ActorID, user.ID)
	}
	if entry.ActorLabel != user.Email {
		t.Fatalf("操作者邮箱 = %q, want %q", entry.ActorLabel, user.Email)
	}
	if entry.Action != "log.task.issued" || entry.Result != "success" {
		t.Fatalf("动作/结果 = %q/%q", entry.Action, entry.Result)
	}
	if entry.RequestID != "req-9" || entry.TraceID != "req-9" {
		t.Fatalf("请求关联字段 = %q/%q", entry.RequestID, entry.TraceID)
	}
	if entry.IP != "198.51.100.7" {
		t.Fatalf("IP = %q, want 198.51.100.7", entry.IP)
	}
}
