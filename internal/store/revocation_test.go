package store

import (
	"testing"
	"time"
)

// TestRevocationQueriesMatchSchema 锁定吊销相关查询的列顺序。
// 历史缺陷：GetCertificateBySerial/ListRevokedCertificates 查询了 certificates
// 表中不存在的 acme_order_id/acme_account_id，任何调用都会在运行时报错。
func TestRevocationQueriesMatchSchema(t *testing.T) {
	s := newTestStore(t)
	now := time.Now().UTC().Add(-time.Hour)

	const caID int64 = 7
	const serial = "4A1B2C3D"

	if _, err := s.DB.Exec(`INSERT INTO certificates(
		task_id,domains,primary_domain,issuer,ca,source,private_ca_id,
		cert_pem,key_pem,fullchain_pem,serial,not_before,not_after,status,
		revoked_at,revoke_reason,created_at
	) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		0, `["internal.example.com"]`, "internal.example.com", "Test CA", "private-ca:7", "task", caID,
		"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", "", "", serial,
		now.Add(-time.Hour), now.Add(24*time.Hour), "revoked",
		now, 1, now,
	); err != nil {
		t.Fatalf("插入测试证书失败: %v", err)
	}

	got, err := s.GetCertificateBySerial(caID, serial)
	if err != nil {
		t.Fatalf("GetCertificateBySerial 查询失败: %v", err)
	}
	if got.Serial != serial {
		t.Fatalf("GetCertificateBySerial serial = %q，期望 %q", got.Serial, serial)
	}
	if got.PrivateCAID != caID {
		t.Fatalf("GetCertificateBySerial private_ca_id = %d，期望 %d", got.PrivateCAID, caID)
	}

	list, err := s.ListRevokedCertificates(caID)
	if err != nil {
		t.Fatalf("ListRevokedCertificates 查询失败: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("ListRevokedCertificates 返回 %d 条，期望 1 条", len(list))
	}
	if list[0].Serial != serial {
		t.Fatalf("ListRevokedCertificates serial = %q，期望 %q", list[0].Serial, serial)
	}
}
