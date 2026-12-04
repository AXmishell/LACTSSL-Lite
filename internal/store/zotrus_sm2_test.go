package store

import (
	"strings"
	"testing"

	"lactssl/internal/model"
	"lactssl/internal/util"
)

// TestZotrusSM2OrderRoundTrip 验证 SM2 订单附加材料加密往返与删除级联。
func TestZotrusSM2OrderRoundTrip(t *testing.T) {
	s := newCipherTestStore(t)

	order := &model.ZotrusOrder{
		TaskID:         42,
		Domains:        []string{"sm2.example.com"},
		KeyType:        "sm2",
		OrderURL:       "https://zotrus.example/order/1",
		FinalizeURL:    "https://zotrus.example/finalize/1",
		CertificateURL: "ecc-cert-url",
		KeyPEM:         "ecc-key",
		CSRDER:         "ecc-csr",
		Status:         model.ZotrusOrderPending,
		SM2: &model.ZotrusSM2Order{
			SignKeyPEM:         "sign-key",
			SignCSRDER:         "sign-csr",
			SignCertificateURL: "sign-cert-url",
			EncKeyPEM:          "enc-key",
			EncCSRDER:          "enc-csr",
			EncCertificateURL:  "enc-cert-url",
		},
	}
	if err := s.CreateZotrusOrder(order); err != nil {
		t.Fatalf("创建 SM2 订单失败: %v", err)
	}
	if order.SM2.OrderID != order.ID {
		t.Fatalf("SM2 OrderID = %d，期望 %d", order.SM2.OrderID, order.ID)
	}

	var storedSignKey, storedEncKey string
	if err := s.DB.QueryRow(`SELECT sign_key_pem,enc_key_pem FROM zotrus_sm2_orders WHERE order_id=?`, order.ID).
		Scan(&storedSignKey, &storedEncKey); err != nil {
		t.Fatalf("读取数据库原始 SM2 私钥失败: %v", err)
	}
	if storedSignKey == "sign-key" || storedEncKey == "enc-key" {
		t.Fatal("SM2 私钥不应以明文落库")
	}
	if !strings.HasPrefix(storedSignKey, util.PrefixV1) || !strings.HasPrefix(storedEncKey, util.PrefixV1) {
		t.Fatalf("SM2 私钥未使用字段加密前缀: sign=%q enc=%q", storedSignKey, storedEncKey)
	}

	got, err := s.GetZotrusOrderByID(order.ID)
	if err != nil {
		t.Fatalf("GetZotrusOrderByID 失败: %v", err)
	}
	if got == nil || got.SM2 == nil {
		t.Fatalf("订单未挂载 SM2 材料: %+v", got)
	}
	if got.SM2.SignKeyPEM != "sign-key" || got.SM2.EncKeyPEM != "enc-key" {
		t.Fatalf("SM2 私钥未正确还原: %+v", got.SM2)
	}
	if got.SM2.SignCSRDER != "sign-csr" || got.SM2.EncCSRDER != "enc-csr" {
		t.Fatalf("SM2 CSR 不正确: %+v", got.SM2)
	}
	if got.SM2.SignCertificateURL != "sign-cert-url" || got.SM2.EncCertificateURL != "enc-cert-url" {
		t.Fatalf("SM2 证书 URL 不正确: %+v", got.SM2)
	}

	byTask, err := s.GetZotrusOrderByTask(order.TaskID)
	if err != nil {
		t.Fatalf("GetZotrusOrderByTask 失败: %v", err)
	}
	if byTask == nil || byTask.SM2 == nil || byTask.SM2.SignKeyPEM != "sign-key" {
		t.Fatalf("按任务查询未挂载 SM2 材料: %+v", byTask)
	}

	// 失败订单应清空两套私钥与 CSR，但保留证书 URL。
	if err := s.UpdateZotrusOrderStatus(order.ID, model.ZotrusOrderFailed, "", "验证失败"); err != nil {
		t.Fatalf("更新失败状态失败: %v", err)
	}
	sm2, err := s.GetZotrusSM2Order(order.ID)
	if err != nil {
		t.Fatalf("读取 SM2 材料失败: %v", err)
	}
	if sm2 == nil {
		t.Fatal("失败后 SM2 记录不应被删除")
	}
	if sm2.SignKeyPEM != "" || sm2.EncKeyPEM != "" || sm2.SignCSRDER != "" || sm2.EncCSRDER != "" {
		t.Fatalf("失败订单未清空 SM2 密钥/CSR: %+v", sm2)
	}
	if sm2.SignCertificateURL != "sign-cert-url" || sm2.EncCertificateURL != "enc-cert-url" {
		t.Fatalf("失败订单不应清空证书 URL: %+v", sm2)
	}

	if err := s.DeleteZotrusOrder(order.ID); err != nil {
		t.Fatalf("DeleteZotrusOrder 失败: %v", err)
	}
	gone, err := s.GetZotrusSM2Order(order.ID)
	if err != nil {
		t.Fatalf("删除后读取 SM2 材料失败: %v", err)
	}
	if gone != nil {
		t.Fatalf("删除订单后仍残留 SM2 材料: %+v", gone)
	}
}

// TestDeleteZotrusOrderByTaskRemovesSM2 验证按任务删除订单同时删除 SM2 材料。
func TestDeleteZotrusOrderByTaskRemovesSM2(t *testing.T) {
	s := newCipherTestStore(t)

	for i := 0; i < 2; i++ {
		order := &model.ZotrusOrder{
			TaskID:  77,
			Domains: []string{"sm2.example.com"},
			KeyType: "sm2",
			Status:  model.ZotrusOrderPending,
			SM2: &model.ZotrusSM2Order{
				SignKeyPEM: "sign-key",
				EncKeyPEM:  "enc-key",
			},
		}
		if err := s.CreateZotrusOrder(order); err != nil {
			t.Fatalf("创建第 %d 个 SM2 订单失败: %v", i+1, err)
		}
	}

	if err := s.DeleteZotrusOrderByTask(77); err != nil {
		t.Fatalf("DeleteZotrusOrderByTask 失败: %v", err)
	}
	var count int
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM zotrus_sm2_orders`).Scan(&count); err != nil {
		t.Fatalf("统计 SM2 订单失败: %v", err)
	}
	if count != 0 {
		t.Fatalf("按任务删除后仍残留 %d 条 SM2 材料", count)
	}
}
