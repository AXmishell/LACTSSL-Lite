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

func TestPrivateCANotForIssuingRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	conn, err := db.Open(path, strings.Repeat("11", 32))
	if err != nil {
		t.Fatalf("db.Open returned error: %v", err)
	}
	defer conn.Close()
	codec, err := util.NewCipher([]byte("private-ca-test"))
	if err != nil {
		t.Fatalf("util.NewCipher returned error: %v", err)
	}
	s := New(conn, codec)
	now := time.Now().UTC()
	ca := &model.PrivateCA{
		Name:          "root",
		CommonName:    "root",
		KeyType:       "ecdsa",
		Source:        "generated",
		Serial:        "01",
		CAType:        "root",
		PathLen:       1,
		NotForIssuing: true,
		CertPEM:       "cert-pem",
		KeyPEM:        "key-pem",
		NotBefore:     now,
		NotAfter:      now.Add(time.Hour),
	}
	if err := s.CreatePrivateCA(ca); err != nil {
		t.Fatalf("CreatePrivateCA returned error: %v", err)
	}

	list, err := s.ListPrivateCAs()
	if err != nil {
		t.Fatalf("ListPrivateCAs returned error: %v", err)
	}
	if len(list) != 1 || !list[0].NotForIssuing {
		t.Fatalf("ListPrivateCAs = %#v, want one CA with NotForIssuing", list)
	}

	got, err := s.GetPrivateCA(ca.ID)
	if err != nil {
		t.Fatalf("GetPrivateCA returned error: %v", err)
	}
	if !got.NotForIssuing {
		t.Fatal("GetPrivateCA should return NotForIssuing")
	}
	if got.KeyPEM != "key-pem" {
		t.Fatalf("GetPrivateCA KeyPEM = %q, want %q", got.KeyPEM, "key-pem")
	}

	if err := s.UpdatePrivateCA(ca.ID, "renamed", false); err != nil {
		t.Fatalf("UpdatePrivateCA returned error: %v", err)
	}
	updated, err := s.GetPrivateCA(ca.ID)
	if err != nil {
		t.Fatalf("GetPrivateCA after update returned error: %v", err)
	}
	if updated.Name != "renamed" || updated.NotForIssuing {
		t.Fatalf("updated CA = %#v, want renamed with NotForIssuing=false", updated)
	}
}
