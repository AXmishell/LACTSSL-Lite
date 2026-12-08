package store

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lactssl/internal/db"
	"lactssl/internal/model"
	"lactssl/internal/util"
)

func newSessionTestStore(t *testing.T) (*Store, func()) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "session.db")
	conn, err := db.Open(path, strings.Repeat("11", 32))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	codec, err := util.NewCipher([]byte("session-store-test"))
	if err != nil {
		_ = conn.Close()
		t.Fatalf("util.NewCipher: %v", err)
	}
	return New(conn, codec), func() { _ = conn.Close() }
}

func testSession(id string, userID int64, ip string, now time.Time) *model.Session {
	return &model.Session{
		ID:         id,
		UserID:     userID,
		IP:         ip,
		LoginIP:    ip,
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  now.Add(time.Hour),
	}
}

func TestCreateSessionExclusive(t *testing.T) {
	st, cleanup := newSessionTestStore(t)
	defer cleanup()
	now := time.Now().UTC()

	if err := st.CreateSession(testSession("old", 1, "1.1.1.1", now)); err != nil {
		t.Fatalf("CreateSession old: %v", err)
	}
	if err := st.CreateSession(testSession("other-user", 2, "9.9.9.9", now)); err != nil {
		t.Fatalf("CreateSession other-user: %v", err)
	}
	revoked, err := st.CreateSessionExclusive(testSession("new", 1, "2.2.2.2", now))
	if err != nil {
		t.Fatalf("CreateSessionExclusive: %v", err)
	}
	if revoked != 1 {
		t.Fatalf("revoked = %d, want 1", revoked)
	}
	old, err := st.GetSession("old")
	if err != nil {
		t.Fatalf("GetSession old: %v", err)
	}
	if old.RevokedAt == nil || old.RevokedReason != "replaced" {
		t.Fatalf("old session not replaced: %+v", old)
	}
	other, err := st.GetSession("other-user")
	if err != nil {
		t.Fatalf("GetSession other-user: %v", err)
	}
	if other.RevokedAt != nil {
		t.Fatalf("other user's session should stay active: %+v", other)
	}
	active, err := st.ListSessions(1, now)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(active) != 1 || active[0].ID != "new" {
		t.Fatalf("active sessions = %+v, want only new", active)
	}
}

func TestSwitchSessionIPConditional(t *testing.T) {
	st, cleanup := newSessionTestStore(t)
	defer cleanup()
	now := time.Now().UTC()
	if err := st.CreateSession(testSession("switch", 1, "1.1.1.1", now)); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	ok, err := st.SwitchSessionIP("switch", "1.1.1.1", "2.2.2.2", now)
	if err != nil || !ok {
		t.Fatalf("SwitchSessionIP = %v, %v; want true, nil", ok, err)
	}
	ok, err = st.SwitchSessionIP("switch", "1.1.1.1", "3.3.3.3", now)
	if err != nil {
		t.Fatalf("SwitchSessionIP stale: %v", err)
	}
	if ok {
		t.Fatal("stale SwitchSessionIP should not change the session")
	}
	stored, err := st.GetSession("switch")
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if stored.IP != "2.2.2.2" || stored.PreviousIP != "1.1.1.1" || stored.IPSwitchedAt == nil {
		t.Fatalf("unexpected switched session: %+v", stored)
	}
	if err := st.RebindSessionIP("switch", "4.4.4.4", now); err != nil {
		t.Fatalf("RebindSessionIP: %v", err)
	}
	stored, _ = st.GetSession("switch")
	if stored.IP != "4.4.4.4" || stored.LoginIP != "4.4.4.4" || stored.PreviousIP != "" || stored.IPSwitchedAt != nil {
		t.Fatalf("unexpected rebound session: %+v", stored)
	}
}
