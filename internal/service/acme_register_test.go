package service

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"lactssl/internal/db"
	"lactssl/internal/model"
	"lactssl/internal/store"
	"lactssl/internal/util"
)

// registerTestCipherKey 是固定的 64 位十六进制 SQLCipher 测试密钥。
const registerTestCipherKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

// newRegisterTestManager 创建一个使用临时加密数据库的业务管理器。
func newRegisterTestManager(t *testing.T) *Manager {
	t.Helper()
	conn, err := db.Open(filepath.Join(t.TempDir(), "register.db"), registerTestCipherKey)
	if err != nil {
		t.Fatalf("打开测试数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	cipher, err := util.NewCipher([]byte("register-test-secret"))
	if err != nil {
		t.Fatalf("创建测试加密组件失败: %v", err)
	}
	return New(store.New(conn, cipher))
}

// TestRegisterAccountPersistsURI 验证已保存的 EAB 凭据会立即用于注册账户，
// 且注册得到的账户 URI 会落库，供公共CA页面展示注册状态。
func TestRegisterAccountPersistsURI(t *testing.T) {
	var (
		nonce       atomic.Int64
		accountHits atomic.Int64
		sawEAB      atomic.Bool
	)

	nextNonce := func(w http.ResponseWriter) {
		w.Header().Set("Replay-Nonce", fmt.Sprintf("nonce-%d", nonce.Add(1)))
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/directory", func(w http.ResponseWriter, r *http.Request) {
		writeRegisterTestJSON(t, w, http.StatusOK, map[string]string{
			"newNonce":   "/nonce",
			"newAccount": "/new-account",
			"newOrder":   "/new-order",
		})
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/new-account", func(w http.ResponseWriter, r *http.Request) {
		nextNonce(w)
		accountHits.Add(1)
		var jws struct {
			Payload   string `json:"payload"`
			Protected string `json:"protected"`
		}
		if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
			t.Errorf("解析账户请求失败: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		payload, err := base64.RawURLEncoding.DecodeString(jws.Payload)
		if err != nil {
			t.Errorf("解析账户 payload 失败: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var account map[string]any
		if err := json.Unmarshal(payload, &account); err != nil {
			t.Errorf("解析账户 JSON 失败: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if account["externalAccountBinding"] != nil {
			sawEAB.Store(true)
		}
		w.Header().Set("Location", "http://"+r.Host+"/account/1")
		writeRegisterTestJSON(t, w, http.StatusCreated, map[string]string{"status": "valid"})
	})

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	manager := newRegisterTestManager(t)
	ca := &model.ACMECA{
		PublicID:     "register-ca",
		Name:         "Register Test CA",
		DirectoryURL: server.URL + "/directory",
		EABRequired:  true,
		EABKid:       "kid-1",
		EABHMAC:      "aGVsbG8",
	}
	if err := manager.Store.CreateACMECA(ca); err != nil {
		t.Fatalf("保存测试 CA 失败: %v", err)
	}
	if err := manager.Store.SetSetting("acme.email", "ops@example.com"); err != nil {
		t.Fatalf("保存测试邮箱失败: %v", err)
	}
	if err := manager.Store.SetSetting("acme.key_type", "ecdsa"); err != nil {
		t.Fatalf("保存测试密钥类型失败: %v", err)
	}

	value := ACMECAValue(ca.ID)
	reg, err := manager.RegisterAccount(value)
	if err != nil {
		t.Fatalf("注册 ACME 账户失败: %v", err)
	}
	if accountHits.Load() != 1 {
		t.Fatalf("账户注册请求次数 = %d, 期望 1", accountHits.Load())
	}
	if !sawEAB.Load() {
		t.Fatal("注册请求缺少 externalAccountBinding")
	}
	if reg.AccountURI != server.URL+"/account/1" {
		t.Fatalf("账户 URI = %q, 期望 %q", reg.AccountURI, server.URL+"/account/1")
	}
	stored, err := manager.Store.GetSetting(CAAccountURISettingKey(value))
	if err != nil {
		t.Fatalf("读取账户 URI 失败: %v", err)
	}
	if stored != reg.AccountURI {
		t.Fatalf("落库账户 URI = %q, 期望 %q", stored, reg.AccountURI)
	}
	key, err := manager.Store.GetSecret(CAAccountKeySettingKey(value))
	if err != nil || strings.TrimSpace(key) == "" {
		t.Fatalf("账户密钥未保存: %v", err)
	}

	// 再次注册应复用同一账户密钥，并成功返回（模拟上游返回已有账户）。
	if _, err := manager.RegisterAccount(value); err != nil {
		t.Fatalf("重复注册 ACME 账户失败: %v", err)
	}
}

// TestRegisterAccountRequiresEAB 验证缺少 EAB 凭据时不会发起网络请求。
func TestRegisterAccountRequiresEAB(t *testing.T) {
	manager := newRegisterTestManager(t)
	ca := &model.ACMECA{
		PublicID:     "no-eab-ca",
		Name:         "No EAB CA",
		DirectoryURL: "https://ca.example.test/directory",
		EABRequired:  true,
	}
	if err := manager.Store.CreateACMECA(ca); err != nil {
		t.Fatalf("保存测试 CA 失败: %v", err)
	}
	if _, err := manager.RegisterAccount(ACMECAValue(ca.ID)); err == nil {
		t.Fatal("缺少 EAB 凭据时应返回错误")
	}
}

func writeRegisterTestJSON(t *testing.T, w http.ResponseWriter, status int, body any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		t.Errorf("写入测试响应失败: %v", err)
	}
}
