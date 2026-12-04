package model

import "time"

// ACMECA 是「公共CA」中用户配置的通用 ACME 上游。
// 一个系统可以配置多个上游，使用不同的目录地址。
type ACMECA struct {
	ID int64 `json:"id"`
	// PublicID 是对外展示的随机标识，避免暴露自增 ID。
	PublicID string `json:"public_id"`
	Name     string `json:"name"`
	// DirectoryURL 是上游 ACME 目录（directory）地址。
	DirectoryURL string `json:"directory_url"`
	// EABRequired 表示注册账户时必须使用 External Account Binding。
	EABRequired bool   `json:"eab_required"`
	EABKid      string `json:"eab_kid"`
	// EABHMAC 只在服务端内部使用，接口响应不返回明文。
	EABHMAC    string `json:"-"`
	EABHMACSet bool   `json:"eab_hmac_set"`
	// Registered 与 AccountURI 是运行期计算字段，不落库：
	// 账户 URI 保存在 settings 中，列表接口据此填充注册状态。
	Registered bool      `json:"registered"`
	AccountURI string    `json:"account_uri,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}
