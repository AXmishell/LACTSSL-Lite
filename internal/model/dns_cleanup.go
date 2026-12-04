package model

import "time"

// DNS 挑战记录清理状态。
const (
	DNSCleanupStateActive  = "active"  // 记录当前仍被认为存在 / 正在使用
	DNSCleanupStatePending = "pending" // 记录必须删除（重试直到成功）
)

// DNSCleanupRecord 是一条需要在挑战流程结束后删除的 DNS 记录。
type DNSCleanupRecord struct {
	ID            int64
	TaskID        int64
	ZotrusOrderID int64
	DNSAccountID  int64
	Domain        string
	Name          string
	RecordType    string // TXT / CNAME（大写）
	Value         string
	Zone          string
	RelativeName  string
	TTL           int
	Token         string
	KeyAuth       string
	Reason        string // "acme" / "zotrus"
	State         string
	Attempts      int
	LastError     string
	NextAttemptAt *time.Time
	CreatedAt     time.Time
	UpdatedAt     time.Time
}
