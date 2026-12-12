package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lactssl/internal/model"
	"lactssl/internal/service"
	"lactssl/internal/store"
)

func TestRestartProcessRejectsWithoutManager(t *testing.T) {
	gin.SetMode(gin.TestMode)
	st := openTestStore(t)
	s := New(st, nil, service.New(st), "entry", nil)
	called := false
	s.RequestRestart = func(RestartReason) bool {
		called = true
		return true
	}

	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/system/restart", nil)
	c.Request.RemoteAddr = "192.0.2.20:54321"
	c.Set(sessionReauthUntilKey, time.Now().Add(time.Minute))

	s.restartProcess(c)

	if recorder.Code != http.StatusConflict {
		t.Fatalf("状态码 = %d, want %d", recorder.Code, http.StatusConflict)
	}
	if called {
		t.Fatal("未检测到管理器时不应提交重启请求")
	}
}

func TestRestartProcessSubmitsManualRestart(t *testing.T) {
	gin.SetMode(gin.TestMode)
	st := openTestStore(t)
	s := New(st, nil, service.New(st), "entry", nil)
	s.RestartManager = "docker"
	var reasons []RestartReason
	s.RequestRestart = func(reason RestartReason) bool {
		reasons = append(reasons, reason)
		return true
	}

	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/system/restart", nil)
	c.Request.RemoteAddr = "192.0.2.21:54321"
	c.Set(sessionReauthUntilKey, time.Now().Add(time.Minute))

	s.restartProcess(c)

	if recorder.Code != http.StatusAccepted {
		t.Fatalf("状态码 = %d, want %d, body=%s", recorder.Code, http.StatusAccepted, recorder.Body.String())
	}
	if len(reasons) != 1 || reasons[0] != RestartManual {
		t.Fatalf("重启来源 = %+v, want [%s]", reasons, RestartManual)
	}
	logs, total, err := st.ListLogsFiltered(store.LogFilter{
		Category: model.LogCategoryOperation,
		Source:   "settings",
	}, 10, 0)
	if err != nil {
		t.Fatalf("查询操作日志失败: %v", err)
	}
	if total != 1 || logs[0].Action != "log.system.restart_requested" {
		t.Fatalf("操作日志 = %+v, want log.system.restart_requested", logs)
	}
}
