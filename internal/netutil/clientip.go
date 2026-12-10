// Package netutil 提供与网络相关的通用解析工具。
package netutil

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Source 表示最终客户端 IP 来自哪一类输入。
type Source string

const (
	// SourceAuto 表示按内置顺序自动选择来源。
	SourceAuto Source = "auto"
	// SourceRemote 表示直接使用 TCP 对端地址。
	SourceRemote Source = "remote"
	// SourceXForwardedFor 表示来自 X-Forwarded-For。
	SourceXForwardedFor Source = "x-forwarded-for"
	// SourceXRealIP 表示来自 X-Real-IP。
	SourceXRealIP Source = "x-real-ip"
)

const (
	defaultMaxHops        = 32
	defaultMaxHeaderBytes = 8 << 10
)

// Hop 是转发链路中的一层。Index 0 是 TCP 对端，随后依次是 X-Forwarded-For
// 从右向左的各个分段。
type Hop struct {
	Index    int
	IP       netip.Addr
	Source   Source
	Valid    bool
	Trusted  bool
	Selected bool
}

// Result 是客户端 IP 解析结果。IP 无效表示 RemoteAddr 本身无法解析。
type Result struct {
	IP     netip.Addr
	Source Source
	// SelectedIndex 是链路上被选中的层号；X-Real-IP 不属于链路，返回 -1。
	SelectedIndex int
	// Chain 是"TCP 对端 + 从右向左的 X-Forwarded-For 分段"构成的完整链路。
	Chain    []Hop
	Warnings []string
}

// Options 控制解析器对有界输入的限制与来源偏好。
type Options struct {
	MaxHops        int
	MaxHeaderBytes int
	// Preferred 指定优先尝试的来源；未配置时按 X-Forwarded-For、X-Real-IP 的顺序尝试。
	Preferred Source
	// TrustedHops 是从服务端向客户端信任的代理层数，RemoteAddr 是第 0 层。
	// 0 表示不信任任何转发头；1 表示只信任最近一层代理（等价于取最右侧 XFF）。
	TrustedHops int
}

// DefaultOptions 返回生产环境使用的默认限制。
func DefaultOptions() Options {
	return Options{MaxHops: defaultMaxHops, MaxHeaderBytes: defaultMaxHeaderBytes, TrustedHops: 1}
}

// ParsePeer 解析 TCP 对端地址。兼容带端口、裸 IP、方括号与 zone 写法。
func ParsePeer(remoteAddr string) (netip.Addr, bool) {
	raw := strings.TrimSpace(remoteAddr)
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.Trim(raw, "[]")
	if index := strings.LastIndexByte(raw, '%'); index >= 0 {
		raw = raw[:index]
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// ParseHeaderIP 解析转发头中的单个地址。XFF 标准不带端口，因此带端口的项视为非法。
func ParseHeaderIP(raw string) (netip.Addr, bool) {
	raw = strings.TrimSpace(raw)
	raw = strings.Trim(raw, "[]")
	if raw == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// Resolve 计算最终客户端 IP。
//
// 链路为 [TCP 对端] + reverse(X-Forwarded-For 分段)，TrustedHops 表示从服务端
// 向客户端信任的代理层数，因此客户端 IP 就是 chain[TrustedHops]。默认 1 层，
// 等同于旧版"取最右侧 XFF"的行为；0 表示完全忽略转发头。
//
// 不再校验请求是否来自可信代理：按 Preferred 指定的来源优先解析，随后依次尝试
// X-Forwarded-For、X-Real-IP；全部不可用时回退 TCP 对端地址。
func Resolve(remoteAddr string, header http.Header, opts Options) Result {
	if opts.MaxHops <= 0 {
		opts.MaxHops = defaultMaxHops
	}
	if opts.MaxHeaderBytes <= 0 {
		opts.MaxHeaderBytes = defaultMaxHeaderBytes
	}
	trustedHops := opts.TrustedHops
	if trustedHops < 0 {
		trustedHops = 0
	}

	peer, ok := ParsePeer(remoteAddr)
	if !ok {
		return Result{Source: SourceRemote, SelectedIndex: 0, Warnings: []string{"invalid_remote_addr"}}
	}

	warnings := make([]string, 0, 4)
	// 即使本次不信任转发头，也解析出链路供设置页展示；但只在真正尝试转发头
	// 时才记录与头部相关的告警。
	segments := parseXForwardedFor(header.Values("X-Forwarded-For"), opts, &warnings)

	chain := make([]Hop, 0, len(segments)+1)
	chain = append(chain, Hop{Index: 0, IP: peer, Source: SourceRemote, Valid: true})
	for index := len(segments) - 1; index >= 0; index-- {
		addr, valid := ParseHeaderIP(segments[index])
		chain = append(chain, Hop{
			Index:  len(chain),
			IP:     addr,
			Source: SourceXForwardedFor,
			Valid:  valid,
		})
	}

	trustHeaders := normalizePreferred(opts.Preferred) != SourceRemote && trustedHops > 0
	if !trustHeaders {
		// 不信任转发头时无需记录头部告警，链路只用于展示。
		chain[0].Selected = true
		return Result{IP: peer, Source: SourceRemote, SelectedIndex: 0, Chain: chain}
	}
	for index := 0; index < len(chain) && index < trustedHops; index++ {
		chain[index].Trusted = true
	}

	for _, source := range sourceOrder(opts) {
		switch source {
		case SourceXForwardedFor:
			if len(header.Values("X-Forwarded-For")) == 0 {
				continue
			}
			if len(chain) <= trustedHops {
				warnings = append(warnings, "trusted_hops_out_of_range")
				continue
			}
			hop := chain[trustedHops]
			if !hop.Valid {
				warnings = append(warnings, "trusted_hop_unusable")
				continue
			}
			chain[trustedHops].Selected = true
			return Result{
				IP:            hop.IP,
				Source:        SourceXForwardedFor,
				SelectedIndex: trustedHops,
				Chain:         chain,
				Warnings:      dedupeWarnings(warnings),
			}
		case SourceXRealIP:
			if raw := strings.TrimSpace(header.Get("X-Real-IP")); raw != "" {
				if len(raw) > opts.MaxHeaderBytes {
					warnings = append(warnings, "x_real_ip_too_large")
				} else if ip, ok := ParseHeaderIP(raw); ok {
					return Result{
						IP:            ip,
						Source:        SourceXRealIP,
						SelectedIndex: -1,
						Chain:         chain,
						Warnings:      dedupeWarnings(warnings),
					}
				} else {
					warnings = append(warnings, "x_real_ip_unusable")
				}
			}
		}
	}

	chain[0].Selected = true
	warnings = append(warnings, "headers_unusable")
	return Result{
		IP:            peer,
		Source:        SourceRemote,
		SelectedIndex: 0,
		Chain:         chain,
		Warnings:      dedupeWarnings(warnings),
	}
}

// parseXForwardedFor 把 X-Forwarded-For 拆成保留位置的分段列表；非法项也保留，
// 便于链路展示与按层定位。超长或超过段数上限时返回 nil 并记录对应告警。
func parseXForwardedFor(values []string, opts Options, warnings *[]string) []string {
	if len(values) == 0 {
		return nil
	}
	raw := strings.Join(values, ",")
	if len(raw) > opts.MaxHeaderBytes {
		*warnings = append(*warnings, "x_forwarded_for_too_large")
		return nil
	}
	if strings.TrimSpace(raw) == "" {
		*warnings = append(*warnings, "x_forwarded_for_unusable")
		return nil
	}
	items := strings.Split(raw, ",")
	if len(items) > opts.MaxHops {
		*warnings = append(*warnings, "x_forwarded_for_unusable")
		return nil
	}
	return items
}

// dedupeWarnings 去掉重复告警并保持原有顺序；无告警时返回 nil。
func dedupeWarnings(warnings []string) []string {
	if len(warnings) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(warnings))
	list := make([]string, 0, len(warnings))
	for _, warning := range warnings {
		if warning == "" || seen[warning] {
			continue
		}
		seen[warning] = true
		list = append(list, warning)
	}
	if len(list) == 0 {
		return nil
	}
	return list
}

// normalizePreferred 把空值与 auto 统一成空来源，避免调用方重复判断。
func normalizePreferred(preferred Source) Source {
	switch strings.ToLower(strings.TrimSpace(string(preferred))) {
	case "", string(SourceAuto):
		return ""
	default:
		return Source(strings.ToLower(strings.TrimSpace(string(preferred))))
	}
}

// sourceOrder 返回本次解析尝试的来源顺序：优先来源在最前，其余保持内置顺序。
func sourceOrder(opts Options) []Source {
	order := make([]Source, 0, 2)
	add := func(source Source) {
		source = normalizePreferred(source)
		switch source {
		case SourceXForwardedFor, SourceXRealIP:
		default:
			return
		}
		for _, existing := range order {
			if existing == source {
				return
			}
		}
		order = append(order, source)
	}
	add(opts.Preferred)
	add(SourceXForwardedFor)
	add(SourceXRealIP)
	return order
}

// Candidate 描述某一个 IP 来源在当前请求中的解析结果，供设置页展示与选择。
type Candidate struct {
	Source   Source
	IP       netip.Addr
	Selected bool
}

// DescribeCandidates 返回设置页需要展示的来源候选。
func DescribeCandidates(remoteAddr string, header http.Header, opts Options) []Candidate {
	if opts.MaxHops <= 0 {
		opts.MaxHops = defaultMaxHops
	}
	if opts.MaxHeaderBytes <= 0 {
		opts.MaxHeaderBytes = defaultMaxHeaderBytes
	}

	actual := Resolve(remoteAddr, header, opts)
	peer, _ := ParsePeer(remoteAddr)
	xForwardedFor, _ := candidateXForwardedFor(header.Values("X-Forwarded-For"), opts)
	// 按层信任时实际选中的 IP 可能不是最右侧分段，这里以解析结果为准，
	// 避免旧候选列表与实际采用的地址不一致。
	if actual.Source == SourceXForwardedFor && actual.IP.IsValid() {
		xForwardedFor = actual.IP
	}
	xRealIP, _ := candidateXRealIP(header.Get("X-Real-IP"), opts)

	return []Candidate{
		{Source: SourceXForwardedFor, IP: xForwardedFor, Selected: actual.Source == SourceXForwardedFor},
		{Source: SourceXRealIP, IP: xRealIP, Selected: actual.Source == SourceXRealIP},
		{Source: SourceRemote, IP: peer, Selected: actual.Source == SourceRemote},
	}
}

func candidateXForwardedFor(values []string, opts Options) (netip.Addr, bool) {
	if len(values) == 0 {
		return netip.Addr{}, false
	}
	raw := strings.Join(values, ",")
	if strings.TrimSpace(raw) == "" || len(raw) > opts.MaxHeaderBytes {
		return netip.Addr{}, false
	}
	items := strings.Split(raw, ",")
	if len(items) > opts.MaxHops {
		return netip.Addr{}, false
	}
	// 候选值展示离服务器最近的一个合法分段。
	for index := len(items) - 1; index >= 0; index-- {
		if ip, ok := ParseHeaderIP(items[index]); ok {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

func candidateXRealIP(raw string, opts Options) (netip.Addr, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > opts.MaxHeaderBytes {
		return netip.Addr{}, false
	}
	return ParseHeaderIP(raw)
}
