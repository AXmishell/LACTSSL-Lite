package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lactssl/internal/db"
	"lactssl/internal/model"
	"lactssl/internal/store"
	"lactssl/internal/util"
)

func newSessionBindingTestServer(t *testing.T) (*Server, func()) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "session-binding.db")
	conn, err := db.Open(path, strings.Repeat("11", 32))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	codec, err := util.NewCipher([]byte("session-binding-test"))
	if err != nil {
		_ = conn.Close()
		t.Fatalf("util.NewCipher: %v", err)
	}
	return &Server{Store: store.New(conn, codec)}, func() { _ = conn.Close() }
}

func sessionBindingContext(ip string) *gin.Context {
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Set(clientIPKey, ip)
	return c
}

func createBindingSession(t *testing.T, st *store.Store, id, ip string, now time.Time) *model.Session {
	t.Helper()
	session := &model.Session{
		ID:         id,
		UserID:     1,
		IP:         ip,
		LoginIP:    ip,
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(time.Hour),
	}
	if err := st.CreateSession(session); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return session
}

func TestCheckSessionIPStrict(t *testing.T) {
	srv, cleanup := newSessionBindingTestServer(t)
	defer cleanup()
	now := time.Now().UTC()
	session := createBindingSession(t, srv.Store, "strict-1", "1.1.1.1", now)
	policy := model.DefaultSessionPolicy()
	policy.IPPolicy = model.SessionIPPolicyStrict

	if err := srv.checkSessionIP(sessionBindingContext("1.1.1.1"), session, policy, now); err != nil {
		t.Fatalf("same IP should pass: %v", err)
	}
	if err := srv.checkSessionIP(sessionBindingContext("2.2.2.2"), session, policy, now); !errors.Is(err, errSessionIPChanged) {
		t.Fatalf("changed IP error = %v, want %v", err, errSessionIPChanged)
	}
	stored, err := srv.Store.GetSession("strict-1")
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if stored.RevokedAt == nil || stored.RevokedReason != sessionRevokedIPChanged {
		t.Fatalf("session not revoked with reason: %+v", stored)
	}
}

func TestCheckSessionIPGuarded(t *testing.T) {
	srv, cleanup := newSessionBindingTestServer(t)
	defer cleanup()
	now := time.Now().UTC()
	policy := model.DefaultSessionPolicy()
	policy.IPPolicy = model.SessionIPPolicyGuarded
	policy.IPWindowSeconds = 300

	session := createBindingSession(t, srv.Store, "guarded-1", "1.1.1.1", now)

	// 新 IP 首次出现允许切换。
	if err := srv.checkSessionIP(sessionBindingContext("2.2.2.2"), session, policy, now); err != nil {
		t.Fatalf("first switch should pass: %v", err)
	}
	stored, err := srv.Store.GetSession("guarded-1")
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if stored.IP != "2.2.2.2" || stored.PreviousIP != "1.1.1.1" || stored.IPSwitchedAt == nil {
		t.Fatalf("unexpected switched session: %+v", stored)
	}

	// 窗口内旧 IP 再次出现，判定并发并撤销。
	if err := srv.checkSessionIP(sessionBindingContext("1.1.1.1"), stored, policy, now.Add(time.Second)); !errors.Is(err, errSessionConcurrentIP) {
		t.Fatalf("concurrent IP error = %v, want %v", err, errSessionConcurrentIP)
	}
	stored, err = srv.Store.GetSession("guarded-1")
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if stored.RevokedAt == nil || stored.RevokedReason != sessionRevokedConcurrentIP {
		t.Fatalf("session not revoked for concurrency: %+v", stored)
	}

	// 窗口结束后允许切回。
	session = createBindingSession(t, srv.Store, "guarded-2", "1.1.1.1", now)
	if err := srv.checkSessionIP(sessionBindingContext("2.2.2.2"), session, policy, now); err != nil {
		t.Fatalf("first switch should pass: %v", err)
	}
	stored, _ = srv.Store.GetSession("guarded-2")
	if err := srv.checkSessionIP(sessionBindingContext("1.1.1.1"), stored, policy, now.Add(301*time.Second)); err != nil {
		t.Fatalf("switch after window should pass: %v", err)
	}
	stored, _ = srv.Store.GetSession("guarded-2")
	if stored.IP != "1.1.1.1" || stored.PreviousIP != "2.2.2.2" {
		t.Fatalf("unexpected switch back: %+v", stored)
	}

	// 窗口内出现第三个 IP，同样撤销。
	session = createBindingSession(t, srv.Store, "guarded-3", "1.1.1.1", now)
	if err := srv.checkSessionIP(sessionBindingContext("2.2.2.2"), session, policy, now); err != nil {
		t.Fatalf("first switch should pass: %v", err)
	}
	stored, _ = srv.Store.GetSession("guarded-3")
	if err := srv.checkSessionIP(sessionBindingContext("3.3.3.3"), stored, policy, now.Add(time.Second)); !errors.Is(err, errSessionConcurrentIP) {
		t.Fatalf("third IP error = %v, want %v", err, errSessionConcurrentIP)
	}
}

func TestCheckSessionIPEmptyLegacySession(t *testing.T) {
	srv, cleanup := newSessionBindingTestServer(t)
	defer cleanup()
	now := time.Now().UTC()
	session := createBindingSession(t, srv.Store, "legacy-1", "", now)
	policy := model.DefaultSessionPolicy()
	policy.IPPolicy = model.SessionIPPolicyStrict

	if err := srv.checkSessionIP(sessionBindingContext("4.4.4.4"), session, policy, now); err != nil {
		t.Fatalf("empty legacy session should bind current IP: %v", err)
	}
	stored, err := srv.Store.GetSession("legacy-1")
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if stored.IP != "4.4.4.4" || stored.LoginIP != "4.4.4.4" {
		t.Fatalf("legacy session not rebound: %+v", stored)
	}
}
