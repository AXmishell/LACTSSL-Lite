package pluginrepo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestFetchVerifiedIndexHash 校验索引文件哈希，并确认 CRLF 会被规范化。
func TestFetchVerifiedIndexHash(t *testing.T) {
	indexLF := "{\n  \"schema\": 3,\n  \"plugins\": []\n}\n"
	indexCRLF := strings.ReplaceAll(indexLF, "\n", "\r\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(indexCRLF))
	}))
	defer server.Close()

	sum := sha256.Sum256([]byte(indexLF))
	expected := hex.EncodeToString(sum[:])

	index, err := FetchVerified(context.Background(), server.URL+"/plugins.json", expected)
	if err != nil {
		t.Fatalf("FetchVerified() error = %v", err)
	}
	if index.Schema != Schema {
		t.Fatalf("schema = %d, want %d", index.Schema, Schema)
	}

	if _, err := FetchVerified(context.Background(), server.URL+"/plugins.json", strings.Repeat("0", 64)); err == nil {
		t.Fatal("FetchVerified() with wrong hash should fail")
	}
}

// TestDefaultIndexSHA256 确认仓库中的索引哈希文件可被读取且格式合法。
func TestDefaultIndexSHA256(t *testing.T) {
	value := DefaultIndexSHA256()
	if !sha256Pattern.MatchString(value) {
		t.Fatalf("DefaultIndexSHA256() = %q, want 64 lowercase hex", value)
	}
}

// TestFetchVerifiedWithoutHash 确认空哈希保持原有行为。
func TestFetchVerifiedWithoutHash(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"schema":3,"plugins":[]}`))
	}))
	defer server.Close()

	if _, err := FetchVerified(context.Background(), server.URL+"/plugins.json", ""); err != nil {
		t.Fatalf("FetchVerified() error = %v", err)
	}
}
