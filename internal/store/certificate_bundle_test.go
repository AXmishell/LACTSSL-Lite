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

// newCipherTestStore 构造带字段加密组件的 Store。
// 现有 newTestStore 使用 nil Cipher，无法覆盖私钥加密逻辑。
func newCipherTestStore(t *testing.T) *Store {
	t.Helper()
	conn, err := db.OpenWithOptions(db.Options{
		Path:         filepath.Join(t.TempDir(), "test.db"),
		EnsureSchema: true,
		CipherKey:    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
	})
	if err != nil {
		t.Fatalf("打开测试数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	cipher, err := util.NewCipher([]byte("test-field-encryption-key"))
	if err != nil {
		t.Fatalf("创建字段加密组件失败: %v", err)
	}
	return New(conn, cipher)
}

func createTestCertificate(t *testing.T, s *Store, domain string) *model.Certificate {
	t.Helper()
	now := time.Now().UTC()
	cert := &model.Certificate{
		TaskID:        1,
		Domains:       []string{domain},
		PrimaryDomain: domain,
		Issuer:        "Test CA",
		CA:            "test-ca",
		CertPEM:       "-----BEGIN CERTIFICATE-----\nECC\n-----END CERTIFICATE-----\n",
		KeyPEM:        "ecc-private-key",
		FullchainPEM:  "ecc-fullchain",
		Serial:        "01",
		NotBefore:     now.Add(-time.Hour),
		NotAfter:      now.Add(24 * time.Hour),
		Status:        "valid",
	}
	if err := s.CreateCertificate(cert); err != nil {
		t.Fatalf("创建测试证书失败: %v", err)
	}
	return cert
}

// TestCertificateBundleRoundTrip 验证 SM2 双证书包写入、私钥加密与读取还原。
func TestCertificateBundleRoundTrip(t *testing.T) {
	s := newCipherTestStore(t)
	cert := createTestCertificate(t, s, "sm2.example.com")

	bundle := &model.CertificateBundle{
		CertID:              cert.ID,
		SM2SignCertPEM:      "sign-cert",
		SM2SignKeyPEM:       "sign-private-key",
		SM2SignFullchainPEM: "sign-fullchain",
		SM2EncCertPEM:       "enc-cert",
		SM2EncKeyPEM:        "enc-private-key",
		SM2EncFullchainPEM:  "enc-fullchain",
	}
	if err := s.CreateCertificateBundle(bundle); err != nil {
		t.Fatalf("创建双证书包失败: %v", err)
	}
	if bundle.CreatedAt.IsZero() {
		t.Fatal("创建后未设置 CreatedAt")
	}
	if bundle.BundleType != "sm2-dual" {
		t.Fatalf("默认 BundleType = %q，期望 sm2-dual", bundle.BundleType)
	}

	var storedSignKey, storedEncKey string
	if err := s.DB.QueryRow(`SELECT sign_key_pem,enc_key_pem FROM certificate_bundles WHERE cert_id=?`, cert.ID).
		Scan(&storedSignKey, &storedEncKey); err != nil {
		t.Fatalf("读取数据库原始私钥失败: %v", err)
	}
	if storedSignKey == "sign-private-key" || storedEncKey == "enc-private-key" {
		t.Fatal("私钥不应以明文落库")
	}
	if !strings.HasPrefix(storedSignKey, util.PrefixV1) || !strings.HasPrefix(storedEncKey, util.PrefixV1) {
		t.Fatalf("私钥未使用字段加密前缀: sign=%q enc=%q", storedSignKey, storedEncKey)
	}

	got, err := s.GetCertificateBundle(cert.ID)
	if err != nil {
		t.Fatalf("读取双证书包失败: %v", err)
	}
	if got == nil {
		t.Fatal("读取双证书包返回 nil")
	}
	if got.SM2SignKeyPEM != "sign-private-key" || got.SM2EncKeyPEM != "enc-private-key" {
		t.Fatalf("私钥未正确还原: sign=%q enc=%q", got.SM2SignKeyPEM, got.SM2EncKeyPEM)
	}
	if !got.SM2SignKeyAvailable || !got.SM2EncKeyAvailable {
		t.Fatal("KeyAvailable 应为 true")
	}
	if got.SM2SignCertPEM != "sign-cert" || got.SM2EncCertPEM != "enc-cert" {
		t.Fatalf("证书内容未正确还原: %+v", got)
	}

	missing, err := s.GetCertificateBundle(cert.ID + 1000)
	if err != nil {
		t.Fatalf("查询不存在的双证书包应返回 nil, nil: %v", err)
	}
	if missing != nil {
		t.Fatalf("不存在的双证书包应返回 nil，实际 %+v", missing)
	}
}

// TestCertificateBundleAttachedToList 验证列表查询能带出 HasSM2/SM2Bundle。
func TestCertificateBundleAttachedToList(t *testing.T) {
	s := newCipherTestStore(t)
	withBundle := createTestCertificate(t, s, "with.example.com")
	withoutBundle := createTestCertificate(t, s, "without.example.com")

	if err := s.CreateCertificateBundle(&model.CertificateBundle{
		CertID:              withBundle.ID,
		SM2SignCertPEM:      "sign-cert",
		SM2SignKeyPEM:       "sign-key",
		SM2SignFullchainPEM: "sign-chain",
		SM2EncCertPEM:       "enc-cert",
		SM2EncKeyPEM:        "enc-key",
		SM2EncFullchainPEM:  "enc-chain",
	}); err != nil {
		t.Fatalf("创建双证书包失败: %v", err)
	}

	list, err := s.ListCertificates()
	if err != nil {
		t.Fatalf("ListCertificates 失败: %v", err)
	}
	byID := make(map[int64]model.Certificate, len(list))
	for _, cert := range list {
		byID[cert.ID] = cert
	}
	got, ok := byID[withBundle.ID]
	if !ok {
		t.Fatal("列表缺少带双证书包的证书")
	}
	if !got.HasSM2 || got.SM2Bundle == nil {
		t.Fatalf("列表未挂载双证书包: %+v", got)
	}
	if got.SM2Bundle.SM2SignKeyPEM != "sign-key" || got.SM2Bundle.SM2EncKeyPEM != "enc-key" {
		t.Fatalf("列表中的私钥不正确: %+v", got.SM2Bundle)
	}
	plain, ok := byID[withoutBundle.ID]
	if !ok {
		t.Fatal("列表缺少普通证书")
	}
	if plain.HasSM2 || plain.SM2Bundle != nil {
		t.Fatalf("普通证书不应有双证书包: %+v", plain)
	}

	single, err := s.GetCertificate(withBundle.ID)
	if err != nil {
		t.Fatalf("GetCertificate 失败: %v", err)
	}
	if !single.HasSM2 || single.SM2Bundle == nil {
		t.Fatalf("GetCertificate 未挂载双证书包: %+v", single)
	}

	latest, err := s.LatestTaskCertificate(withBundle.TaskID)
	if err != nil {
		t.Fatalf("LatestTaskCertificate 失败: %v", err)
	}
	if latest == nil {
		t.Fatal("LatestTaskCertificate 返回 nil")
	}
	if latest.ID == withoutBundle.ID {
		// 两张证书同属一个任务，最新一张是 withoutBundle，不应带 bundle。
		if latest.HasSM2 {
			t.Fatalf("最新证书不应有双证书包: %+v", latest)
		}
	}

	taskCerts, err := s.ListTaskCertificates(withBundle.TaskID)
	if err != nil {
		t.Fatalf("ListTaskCertificates 失败: %v", err)
	}
	found := false
	for _, cert := range taskCerts {
		if cert.ID == withBundle.ID {
			found = true
			if !cert.HasSM2 || cert.SM2Bundle == nil {
				t.Fatalf("ListTaskCertificates 未挂载双证书包: %+v", cert)
			}
		}
	}
	if !found {
		t.Fatal("ListTaskCertificates 缺少目标证书")
	}
}

// TestDeleteCertificateRemovesBundle 验证删除证书会级联删除双证书包。
func TestDeleteCertificateRemovesBundle(t *testing.T) {
	s := newCipherTestStore(t)
	cert := createTestCertificate(t, s, "delete.example.com")
	if err := s.CreateCertificateBundle(&model.CertificateBundle{
		CertID:         cert.ID,
		SM2SignKeyPEM:  "sign-key",
		SM2EncKeyPEM:   "enc-key",
		SM2SignCertPEM: "sign-cert",
		SM2EncCertPEM:  "enc-cert",
	}); err != nil {
		t.Fatalf("创建双证书包失败: %v", err)
	}

	if err := s.DeleteCertificate(cert.ID); err != nil {
		t.Fatalf("DeleteCertificate 失败: %v", err)
	}
	var count int
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM certificate_bundles WHERE cert_id=?`, cert.ID).Scan(&count); err != nil {
		t.Fatalf("统计双证书包失败: %v", err)
	}
	if count != 0 {
		t.Fatalf("删除证书后仍残留 %d 条双证书包", count)
	}
}

// TestCleanupCertificatesRemovesBundles 验证批量清理同样删除双证书包且返回行数不变。
func TestCleanupCertificatesRemovesBundles(t *testing.T) {
	s := newCipherTestStore(t)
	cert := createTestCertificate(t, s, "cleanup.example.com")
	if err := s.CreateCertificateBundle(&model.CertificateBundle{
		CertID:        cert.ID,
		SM2SignKeyPEM: "sign-key",
		SM2EncKeyPEM:  "enc-key",
	}); err != nil {
		t.Fatalf("创建双证书包失败: %v", err)
	}

	deleted, err := s.CleanupAllCertificates()
	if err != nil {
		t.Fatalf("CleanupAllCertificates 失败: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("清理数量 = %d，期望 1", deleted)
	}
	var count int
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM certificate_bundles`).Scan(&count); err != nil {
		t.Fatalf("统计双证书包失败: %v", err)
	}
	if count != 0 {
		t.Fatalf("清理证书后仍残留 %d 条双证书包", count)
	}
}
