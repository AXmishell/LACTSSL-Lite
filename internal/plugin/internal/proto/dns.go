package pluginproto

import protocol "lactssl/pluginsdk/protocol"

type (
	DNSManifest  = protocol.DNSManifest
	DNSProvider  = protocol.DNSProvider
	DNSField     = protocol.DNSField
	DNSOption    = protocol.DNSOption
	DNSCondition = protocol.DNSCondition
	DNSRequest   = protocol.DNSRequest
)

const (
	// FeatureRecordWrite 表示服务商支持写入任意名称/值的 TXT/CNAME 记录。
	FeatureRecordWrite = protocol.FeatureRecordWrite
)
