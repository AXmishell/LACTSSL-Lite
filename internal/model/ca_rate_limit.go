package model

import "time"

// 实际限速记录的来源。
const (
	// CARateLimitSourceManual 表示管理员在界面手工维护。
	CARateLimitSourceManual = "manual"
	// CARateLimitSourceOfficial 表示从内置官方参考快照导入。
	CARateLimitSourceOfficial = "official"
	// CARateLimitSourceObserved 表示从 CA 返回的 429 限流详情中观测采纳。
	CARateLimitSourceObserved = "observed"
)

// CARateLimit 是管理员维护的公共 CA 实际限速值。
// 这些值仅用于界面参考，不参与限流、调度、失败切换或重试逻辑。
type CARateLimit struct {
	ID            int64     `json:"id"`
	CAValue       string    `json:"ca_value"`
	Scope         string    `json:"scope"`
	Metric        string    `json:"metric"`
	Endpoint      string    `json:"endpoint"`
	Limit         int       `json:"limit"`
	WindowSeconds int       `json:"window_seconds"`
	Burst         int       `json:"burst"`
	Note          string    `json:"note"`
	Source        string    `json:"source"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// CARateLimitObservation 记录一次从 CA 限流错误中解析出的观测值。
// 只有管理员采纳后才会写入实际限速表。
type CARateLimitObservation struct {
	ID                int64     `json:"id"`
	CAValue           string    `json:"ca_value"`
	Scope             string    `json:"scope"`
	Metric            string    `json:"metric"`
	Endpoint          string    `json:"endpoint"`
	Limit             int       `json:"limit"`
	WindowSeconds     int       `json:"window_seconds"`
	Burst             int       `json:"burst"`
	RetryAfterSeconds int       `json:"retry_after_seconds"`
	Detail            string    `json:"detail"`
	Status            string    `json:"status"`
	ObservedAt        time.Time `json:"observed_at"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}
