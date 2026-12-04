package luaplugin

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	glua "github.com/yuin/gopher-lua"
)

// acmeModule 提供 DNS-01 challenge 的 FQDN 与 TXT 值计算，
// 与 lego dns01.GetChallengeInfo 保持一致。
//
// lactssl.acme.challenge(domain, keyAuth, recordName?, recordValue?, recordType?)
// 支持 ZoTrus 风格的自定义记录：传入 recordName/recordValue 时直接返回该记录，
// recordType 缺省为 TXT；未传 recordName 时回退到运行时注入的全局
// __lactssl_record，从而让只写两参的旧脚本也能处理宿主下发的 record_* 字段。
// 官方脚本在普通 ACME 流程中会把 ctx.record_name 等字段传成 nil，此时同样
// 回退到全局记录（标准 _acme-challenge TXT），保持历史行为。
func acmeModule(L *glua.LState) *glua.LTable {
	module := L.NewTable()
	module.RawSetString("challenge", L.NewFunction(safeFunction(func(L *glua.LState) int {
		domain := strings.TrimSpace(L.CheckString(1))
		keyAuth := L.CheckString(2)
		recordName := strings.TrimSpace(L.OptString(3, ""))
		recordValue := L.OptString(4, "")
		recordType := strings.TrimSpace(L.OptString(5, ""))
		recordZone := ""
		recordRelativeName := ""
		recordTTL := 0
		if recordName == "" {
			// 旧脚本只传两参（或官方脚本传 3 个 nil）时，从运行时注入的
			// 全局记录读取宿主下发的字段。
			if record, ok := L.GetGlobal("__lactssl_record").(*glua.LTable); ok {
				recordName = strings.TrimSpace(glua.LVAsString(record.RawGetString("name")))
				if recordName == "" {
					recordName = strings.TrimSpace(glua.LVAsString(record.RawGetString("fqdn")))
				}
				recordValue = glua.LVAsString(record.RawGetString("value"))
				recordType = strings.TrimSpace(glua.LVAsString(record.RawGetString("type")))
				recordZone = strings.TrimSpace(glua.LVAsString(record.RawGetString("zone")))
				recordRelativeName = glua.LVAsString(record.RawGetString("relative_name"))
				recordTTL = int(glua.LVAsNumber(record.RawGetString("ttl")))
			}
		}
		if recordName != "" {
			if recordValue == "" {
				L.RaiseError("lactssl.acme.challenge: record_name 非空时 record_value 不能为空")
				return 0
			}
			recordType = strings.ToUpper(recordType)
			if recordType == "" {
				recordType = "TXT"
			}
			recordName = strings.TrimRight(recordName, ".")
			table := L.NewTable()
			table.RawSetString("fqdn", glua.LString(recordName+"."))
			table.RawSetString("name", glua.LString(recordName))
			table.RawSetString("value", glua.LString(recordValue))
			table.RawSetString("type", glua.LString(recordType))
			table.RawSetString("zone", glua.LString(recordZone))
			table.RawSetString("relative_name", glua.LString(recordRelativeName))
			table.RawSetString("ttl", glua.LNumber(recordTTL))
			L.Push(table)
			return 1
		}
		sum := sha256.Sum256([]byte(keyAuth))
		name := standardChallengeName(domain)
		table := L.NewTable()
		table.RawSetString("fqdn", glua.LString(name+"."))
		table.RawSetString("name", glua.LString(name))
		table.RawSetString("value", glua.LString(base64.RawURLEncoding.EncodeToString(sum[:])))
		table.RawSetString("type", glua.LString("TXT"))
		table.RawSetString("zone", glua.LString(""))
		table.RawSetString("relative_name", glua.LString(""))
		table.RawSetString("ttl", glua.LNumber(0))
		L.Push(table)
		return 1
	})))
	return module
}

// recordModule 暴露宿主下发的通用记录上下文。
//
// lactssl.record.get(ctx) 返回 ctx.record 表；缺失时返回 nil 与错误，
// 便于脚本在旧宿主或非 DNS challenge 场景中显式处理。
// lactssl.record.is_cname(ctx) 返回 ctx.record.type 是否为 CNAME（大小写不敏感），
// 缺失或非 CNAME 时返回 false，供脚本判断是否支持该记录类型。
func recordModule(L *glua.LState) *glua.LTable {
	module := L.NewTable()
	module.RawSetString("get", L.NewFunction(safeFunction(func(L *glua.LState) int {
		ctx, ok := L.Get(1).(*glua.LTable)
		if !ok {
			L.Push(glua.LNil)
			L.Push(glua.LString("lactssl.record.get: ctx 必须是 table"))
			return 2
		}
		record, ok := ctx.RawGetString("record").(*glua.LTable)
		if !ok {
			L.Push(glua.LNil)
			L.Push(glua.LString("lactssl.record.get: ctx.record 不存在"))
			return 2
		}
		L.Push(record)
		return 1
	})))
	module.RawSetString("is_cname", L.NewFunction(safeFunction(func(L *glua.LState) int {
		ctx, ok := L.Get(1).(*glua.LTable)
		if !ok {
			L.Push(glua.LBool(false))
			return 1
		}
		record, ok := ctx.RawGetString("record").(*glua.LTable)
		if !ok {
			L.Push(glua.LBool(false))
			return 1
		}
		recordType := strings.TrimSpace(glua.LVAsString(record.RawGetString("type")))
		L.Push(glua.LBool(strings.EqualFold(recordType, "CNAME")))
		return 1
	})))
	return module
}

func timeModule(L *glua.LState) *glua.LTable {
	module := L.NewTable()
	module.RawSetString("now", L.NewFunction(safeFunction(func(L *glua.LState) int {
		L.Push(glua.LNumber(time.Now().Unix()))
		return 1
	})))
	module.RawSetString("now_milli", L.NewFunction(safeFunction(func(L *glua.LState) int {
		L.Push(glua.LNumber(time.Now().UnixMilli()))
		return 1
	})))
	module.RawSetString("format", L.NewFunction(safeFunction(func(L *glua.LState) int {
		unix := int64(L.CheckNumber(1))
		layout := L.OptString(2, time.RFC3339)
		L.Push(glua.LString(time.Unix(unix, 0).Format(layout)))
		return 1
	})))
	module.RawSetString("format_utc", L.NewFunction(safeFunction(func(L *glua.LState) int {
		unix := int64(L.CheckNumber(1))
		layout := L.OptString(2, time.RFC3339)
		L.Push(glua.LString(time.Unix(unix, 0).UTC().Format(layout)))
		return 1
	})))
	return module
}

func dnsModule(L *glua.LState) *glua.LTable {
	module := L.NewTable()
	module.RawSetString("lookup_txt", L.NewFunction(safeFunction(func(L *glua.LState) int {
		name := L.CheckString(1)
		base := L.Context()
		if base == nil {
			base = context.Background()
		}
		ctx, cancel := context.WithTimeout(base, 10*time.Second)
		defer cancel()
		records, err := net.DefaultResolver.LookupTXT(ctx, name)
		if err != nil {
			L.Push(glua.LNil)
			L.Push(glua.LString(err.Error()))
			return 2
		}
		out := L.NewTable()
		for index, record := range records {
			out.RawSetInt(index+1, glua.LString(record))
		}
		L.Push(out)
		return 1
	})))
	return module
}

func otpModule(L *glua.LState) *glua.LTable {
	module := L.NewTable()
	module.RawSetString("totp", L.NewFunction(safeFunction(func(L *glua.LState) int {
		secret := L.CheckString(1)
		digits := L.OptInt(2, 6)
		period := L.OptInt(3, 30)
		code, err := totpCode(secret, digits, period)
		if err != nil {
			L.Push(glua.LNil)
			L.Push(glua.LString(err.Error()))
			return 2
		}
		L.Push(glua.LString(code))
		return 1
	})))
	return module
}

func totpCode(secret string, digits, period int) (string, error) {
	if digits <= 0 || digits > 8 {
		digits = 6
	}
	if period <= 0 {
		period = 30
	}
	normalized := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	normalized = strings.TrimRight(normalized, "=")
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(normalized)
	if err != nil {
		return "", fmt.Errorf("无效的 TOTP secret: %w", err)
	}
	counter := uint64(time.Now().Unix()) / uint64(period)
	var buffer [8]byte
	binary.BigEndian.PutUint64(buffer[:], counter)
	mac := hmac.New(sha1.New, key) // #nosec G401 -- TOTP 标准固定使用 HMAC-SHA1
	mac.Write(buffer[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	modulo := uint32(1)
	for i := 0; i < digits; i++ {
		modulo *= 10
	}
	return fmt.Sprintf("%0*d", digits, code%modulo), nil
}

func utilModule(L *glua.LState) *glua.LTable {
	module := L.NewTable()
	setString := func(name string, fn func(string) string) {
		module.RawSetString(name, L.NewFunction(safeFunction(func(L *glua.LState) int {
			L.Push(glua.LString(fn(L.CheckString(1))))
			return 1
		})))
	}
	setString("trim", strings.TrimSpace)
	setString("trim_left", func(value string) string { return strings.TrimLeft(value, " \t\r\n") })
	setString("trim_right", func(value string) string { return strings.TrimRight(value, " \t\r\n") })
	setString("lower", strings.ToLower)
	setString("upper", strings.ToUpper)
	setString("escape_markdown", escapeMarkdown)

	module.RawSetString("replace", L.NewFunction(safeFunction(func(L *glua.LState) int {
		L.Push(glua.LString(strings.ReplaceAll(L.CheckString(1), L.CheckString(2), L.CheckString(3))))
		return 1
	})))
	module.RawSetString("split", L.NewFunction(safeFunction(func(L *glua.LState) int {
		parts := strings.Split(L.CheckString(1), L.CheckString(2))
		out := L.NewTable()
		for index, part := range parts {
			out.RawSetInt(index+1, glua.LString(part))
		}
		L.Push(out)
		return 1
	})))
	module.RawSetString("join", L.NewFunction(safeFunction(func(L *glua.LState) int {
		table := L.CheckTable(1)
		separator := L.OptString(2, "")
		parts := make([]string, 0, table.Len())
		for i := 1; i <= table.Len(); i++ {
			parts = append(parts, table.RawGetInt(i).String())
		}
		L.Push(glua.LString(strings.Join(parts, separator)))
		return 1
	})))
	module.RawSetString("contains", L.NewFunction(safeFunction(func(L *glua.LState) int {
		L.Push(glua.LBool(strings.Contains(L.CheckString(1), L.CheckString(2))))
		return 1
	})))
	module.RawSetString("has_prefix", L.NewFunction(safeFunction(func(L *glua.LState) int {
		L.Push(glua.LBool(strings.HasPrefix(L.CheckString(1), L.CheckString(2))))
		return 1
	})))
	module.RawSetString("has_suffix", L.NewFunction(safeFunction(func(L *glua.LState) int {
		L.Push(glua.LBool(strings.HasSuffix(L.CheckString(1), L.CheckString(2))))
		return 1
	})))
	module.RawSetString("truncate_runes", L.NewFunction(safeFunction(func(L *glua.LState) int {
		L.Push(glua.LString(truncateRunes(L.CheckString(1), L.CheckInt(2))))
		return 1
	})))
	module.RawSetString("truncate_utf8", L.NewFunction(safeFunction(func(L *glua.LState) int {
		L.Push(glua.LString(truncateUTF8Bytes(L.CheckString(1), L.CheckInt(2))))
		return 1
	})))
	module.RawSetString("escape_json_string", L.NewFunction(safeFunction(func(L *glua.LState) int {
		data, _ := json.Marshal(L.CheckString(1))
		text := string(data)
		if len(text) < 2 {
			L.Push(glua.LString(""))
			return 1
		}
		L.Push(glua.LString(text[1 : len(text)-1]))
		return 1
	})))
	module.RawSetString("channel_message", L.NewFunction(safeFunction(func(L *glua.LState) int {
		title := L.OptString(1, "")
		body := L.OptString(2, "")
		if strings.TrimSpace(title) == "" {
			L.Push(glua.LString(body))
			return 1
		}
		L.Push(glua.LString(title + "\n\n" + body))
		return 1
	})))
	module.RawSetString("chain_pem", L.NewFunction(safeFunction(func(L *glua.LState) int {
		L.Push(glua.LString(chainPEM(L.CheckString(1))))
		return 1
	})))
	module.RawSetString("basic_auth", L.NewFunction(safeFunction(func(L *glua.LState) int {
		value := base64.StdEncoding.EncodeToString([]byte(L.CheckString(1) + ":" + L.CheckString(2)))
		L.Push(glua.LString("Basic " + value))
		return 1
	})))
	return module
}

// chainPEM 去掉 fullchain 中的第一张叶子证书，返回中间证书链。
func chainPEM(fullchain string) string {
	blocks := strings.Split(fullchain, "-----END CERTIFICATE-----")
	if len(blocks) < 2 {
		return ""
	}
	var builder strings.Builder
	for _, block := range blocks[1:] {
		block = strings.TrimSpace(block)
		if block == "" {
			continue
		}
		if builder.Len() > 0 {
			builder.WriteString("\n")
		}
		builder.WriteString(block)
		builder.WriteString("\n-----END CERTIFICATE-----\n")
	}
	return builder.String()
}

// urlModule 提供少量 URL 组合能力，避免脚本手工拼接查询参数时漏转义。
func urlModule(L *glua.LState) *glua.LTable {
	module := L.NewTable()
	module.RawSetString("add_query", L.NewFunction(safeFunction(func(L *glua.LState) int {
		raw := L.CheckString(1)
		values := tableStringMap(L, L.Get(2))
		parsed, err := url.Parse(raw)
		if err != nil {
			L.Push(glua.LNil)
			L.Push(glua.LString(err.Error()))
			return 2
		}
		query := parsed.Query()
		for key, value := range values {
			query.Set(key, value)
		}
		parsed.RawQuery = query.Encode()
		L.Push(glua.LString(parsed.String()))
		return 1
	})))
	module.RawSetString("path_escape", L.NewFunction(safeFunction(func(L *glua.LState) int {
		L.Push(glua.LString(url.PathEscape(L.CheckString(1))))
		return 1
	})))
	return module
}

var markdownEscaper = strings.NewReplacer(
	`\`, `\\`, `*`, `\*`, `_`, `\_`, `[`, `\[`, `]`, `\]`,
	`(`, `\(`, `)`, `\)`, `#`, `\#`, `>`, `\>`, `~`, `\~`,
	"`", "\\`", `@`, `\@`,
)

func escapeMarkdown(value string) string { return markdownEscaper.Replace(value) }

func truncateRunes(value string, limit int) string {
	if limit <= 0 {
		return value
	}
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit]) + "..."
}

func truncateUTF8Bytes(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(value) <= limit {
		return value
	}
	if limit < 3 {
		// 预留不出 "..." 的空间时，直接截到 limit 字节内最后一个完整 rune，
		// 避免 limit 为 1/2 时出现负索引 panic 或半个 UTF-8 字符。
		cut := limit
		for cut > 0 && !utf8.RuneStart(value[cut]) {
			cut--
		}
		return value[:cut]
	}
	cut := limit - 3
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut] + "..."
}

func parseNumber(value string) (float64, bool) {
	number, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
	return number, err == nil
}
