// Package dnsprovider 定义 DNS challenge 服务商接口。
//
// 该接口定义主程序与 DNS 插件之间的 challenge 契约，便于插件实现
// 在服务层和各类 DNS 插件之间复用。
package dnsprovider

import (
	"errors"
	"time"
)

// Provider 实现 DNS challenge 的呈现与清理。
//
// Present 将 challenge 记录发布到 DNS；CleanUp 在 Present 成功后由
// 调用方清理记录。
type Provider interface {
	Present(domain, token, keyAuth string) error
	CleanUp(domain, token, keyAuth string) error
}

// ProviderTimeout 允许服务商自定义 DNS 传播等待的超时与轮询间隔。
type ProviderTimeout interface {
	Timeout() (time.Duration, time.Duration)
}

// Record 描述一条需要由服务商写入的 DNS 记录。
//
// Domain/Token/KeyAuth 保留传统 DNS-01 challenge 的上下文，Name/Type/Value
// 描述任意记录内容（例如 ZoTrus 风格的自定义 TXT 记录或 CNAME 委派）。
type Record struct {
	// Domain 是本次签发对应的域名。
	Domain string
	// Name 是记录的完整域名；为空时由服务商按 Domain 推导。
	Name string
	// Type 是记录类型，例如 TXT 或 CNAME；为空时视为 TXT。
	Type string
	// Value 是记录值。
	Value string
	// Zone 是记录所属的 DNS zone；为空时由服务商自行推导。
	Zone string
	// RelativeName 是记录在 Zone 内的相对名称；为空时由服务商按 Name 推导。
	RelativeName string
	// TTL 是记录的生存时间（秒）；<=0 表示使用服务商默认值。
	TTL int
	// Token 是 challenge 令牌，保留用于日志与兼容。
	Token string
	// KeyAuth 是 challenge 授权串，保留用于兼容。
	KeyAuth string
}

// RecordWriter 允许服务商写入任意名称/类型/值的 DNS 记录。
//
// 支持 ZoTrus 风格 DNS-01 challenge（自定义记录名、CNAME 委派等）的服务商
// 实现该接口；仅实现 Provider 的服务商不支持任意记录写入。
type RecordWriter interface {
	// PresentRecord 写入一条记录。
	PresentRecord(Record) error
	// CleanUpRecord 清理此前写入的记录。
	CleanUpRecord(Record) error
}

// ErrRecordUnsupported 表示当前服务商不支持任意记录写入。
var ErrRecordUnsupported = errors.New("dns provider does not support arbitrary record writes")

// ErrCNAMENotSupported 表示服务商只支持 TXT 验证记录，不支持 CNAME。
var ErrCNAMENotSupported = errors.New("dns provider does not support CNAME records")
