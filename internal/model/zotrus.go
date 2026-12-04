package model

import "time"

// 零信 ZoTrus 的 dns-01 挑战不是 RFC 8555 的固定 `_acme-challenge`，
// 而是由服务端返回 tokenPath / tokenType，客户端据此写入
// `_<tokenPath>.<domain>`。这些状态在自动写入与后台重试期间需要持久化。
const (
	ZotrusOrderPending   = "pending"
	ZotrusOrderVerifying = "verifying"
	ZotrusOrderIssued    = "issued"
	ZotrusOrderFailed    = "failed"
)

// ZotrusChallenge 是一条由 DNS 账户自动写入的零信 DNS 验证记录。
type ZotrusChallenge struct {
	Domain           string `json:"domain"`
	AuthorizationURL string `json:"authorization_url"`
	ChallengeURL     string `json:"challenge_url"`
	Token            string `json:"token"`
	TokenPath        string `json:"token_path"`
	TokenType        string `json:"token_type"`
	RecordName       string `json:"record_name"`
	RecordType       string `json:"record_type"`
	RecordValue      string `json:"record_value"`
	Status           string `json:"status"`
	Error            string `json:"error,omitempty"`
}

// ZotrusOrder 保存一次等待自动完成 DNS 验证的零信订单。
// KeyPEM 与 CSRDER 不直接暴露给接口层；KeyPEM 在 Store 中加密存储。
type ZotrusOrder struct {
	ID             int64             `json:"id"`
	TaskID         int64             `json:"task_id"`
	Domains        []string          `json:"domains"`
	KeyType        string            `json:"key_type"`
	OrderURL       string            `json:"order_url"`
	AccountURI     string            `json:"account_uri,omitempty"`
	FinalizeURL    string            `json:"finalize_url"`
	CertificateURL string            `json:"certificate_url"`
	KeyPEM         string            `json:"-"`
	CSRDER         string            `json:"-"`
	Challenges     []ZotrusChallenge `json:"challenges"`
	Status         string            `json:"status"`
	Error          string            `json:"error"`
	// SM2 保存零信 SM2 双证书订单的签名/加密两套密钥与 CSR。
	SM2       *ZotrusSM2Order `json:"sm2,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// ZotrusSM2Order 保存零信 SM2 双证书订单的附加信息。
// 基础 zotrus_orders 行仍保存 ECC 证书的 KeyPEM/CSRDER/CertificateURL，
// 本结构只保存 SM2 签名证书与加密证书两套材料；私钥在 Store 中加密存储。
type ZotrusSM2Order struct {
	OrderID            int64     `json:"order_id"`
	SignKeyPEM         string    `json:"-"`
	SignCSRDER         string    `json:"-"`
	SignCertificateURL string    `json:"sign_certificate_url"`
	EncKeyPEM          string    `json:"-"`
	EncCSRDER          string    `json:"-"`
	EncCertificateURL  string    `json:"enc_certificate_url"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// ZotrusRetry 是后台自动重试零信 DNS 验证时使用的轻量索引。
type ZotrusRetry struct {
	TaskID  int64 `json:"task_id"`
	OrderID int64 `json:"order_id"`
}
