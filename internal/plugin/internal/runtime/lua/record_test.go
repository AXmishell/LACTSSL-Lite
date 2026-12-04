package luaplugin

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeRecordScript(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "plugin.lua")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("写入 Lua 脚本失败: %v", err)
	}
	return path
}

// executeRecordScript 执行脚本的 present action；失败时返回错误。
func executeRecordScript(t *testing.T, body string, request map[string]any) (map[string]any, error) {
	t.Helper()
	path := writeRecordScript(t, body)
	result, err := Execute(context.Background(), path, "present", request, Config{AllowNetwork: false})
	if err != nil {
		return nil, err
	}
	table, ok := result.(map[string]any)
	if !ok {
		t.Fatalf("Execute() 返回值 = %T, 期望 map[string]any", result)
	}
	return table, nil
}

func assertRecordField(t *testing.T, table map[string]any, key, want string) {
	t.Helper()
	got, ok := table[key].(string)
	if !ok {
		t.Fatalf("record[%q] = %T, 期望 string", key, table[key])
	}
	if got != want {
		t.Fatalf("record[%q] = %q, 期望 %q", key, got, want)
	}
}

func assertRecordNumber(t *testing.T, table map[string]any, key string, want float64) {
	t.Helper()
	got, ok := table[key].(float64)
	if !ok {
		t.Fatalf("record[%q] = %T, 期望 float64", key, table[key])
	}
	if got != want {
		t.Fatalf("record[%q] = %v, 期望 %v", key, got, want)
	}
}

func TestChallengeExplicitRecordArgs(t *testing.T) {
	body := `
return {
  present = function(ctx)
    local record = lactssl.acme.challenge(ctx.domain, ctx.key_auth, "custom.example.com", "custom-value", "cname")
    return { fqdn = record.fqdn, value = record.value, type = record.type }
  end,
}
`
	table, err := executeRecordScript(t, body, map[string]any{
		"domain":   "example.com",
		"key_auth": "ignored",
	})
	if err != nil {
		t.Fatalf("Execute() 出错: %v", err)
	}
	assertRecordField(t, table, "fqdn", "custom.example.com.")
	assertRecordField(t, table, "value", "custom-value")
	assertRecordField(t, table, "type", "CNAME")
}

func TestChallengeFallsBackToInjectedRecord(t *testing.T) {
	body := `
return {
  present = function(ctx)
    local record = lactssl.acme.challenge(ctx.domain, ctx.key_auth)
    return { fqdn = record.fqdn, value = record.value, type = record.type }
  end,
}
`
	table, err := executeRecordScript(t, body, map[string]any{
		"domain":       "example.com",
		"key_auth":     "ignored",
		"record_name":  "_acme-challenge.delegated.example.",
		"record_value": "runtime-value",
		"record_type":  "cname",
	})
	if err != nil {
		t.Fatalf("Execute() 出错: %v", err)
	}
	assertRecordField(t, table, "fqdn", "_acme-challenge.delegated.example.")
	assertRecordField(t, table, "value", "runtime-value")
	assertRecordField(t, table, "type", "CNAME")
}

func TestChallengeStandardTXTWithoutRecordFields(t *testing.T) {
	body := `
return {
  present = function(ctx)
    local record = lactssl.acme.challenge(ctx.domain, ctx.key_auth)
    return { fqdn = record.fqdn, value = record.value, type = record.type }
  end,
}
`
	const keyAuth = "key-auth"
	table, err := executeRecordScript(t, body, map[string]any{
		"domain":   "example.com",
		"key_auth": keyAuth,
	})
	if err != nil {
		t.Fatalf("Execute() 出错: %v", err)
	}
	sum := sha256.Sum256([]byte(keyAuth))
	assertRecordField(t, table, "fqdn", "_acme-challenge.example.com.")
	assertRecordField(t, table, "value", base64.RawURLEncoding.EncodeToString(sum[:]))
	assertRecordField(t, table, "type", "TXT")
}

// TestRecordContextStandardChallenge 验证传统 domain/key_auth 请求也会注入
// ctx.record，且内容与标准 DNS-01 challenge 一致。
func TestRecordContextStandardChallenge(t *testing.T) {
	body := `
return {
  present = function(ctx)
    return {
      name = ctx.record.name,
      fqdn = ctx.record.fqdn,
      type = ctx.record.type,
      value = ctx.record.value,
      zone = ctx.record.zone,
      relative_name = ctx.record.relative_name,
      ttl = ctx.record.ttl,
    }
  end,
}
`
	const keyAuth = "key-auth"
	table, err := executeRecordScript(t, body, map[string]any{
		"domain":   "example.com.",
		"key_auth": keyAuth,
	})
	if err != nil {
		t.Fatalf("Execute() 出错: %v", err)
	}
	sum := sha256.Sum256([]byte(keyAuth))
	assertRecordField(t, table, "name", "_acme-challenge.example.com")
	assertRecordField(t, table, "type", "TXT")
	assertRecordField(t, table, "value", base64.RawURLEncoding.EncodeToString(sum[:]))
	assertRecordField(t, table, "zone", "")
	assertRecordField(t, table, "relative_name", "")
	assertRecordNumber(t, table, "ttl", 0)
}

// TestRecordContextExplicitRecord 验证宿主通过 record_* 字段下发的任意记录
// 会完整进入 ctx.record，类型缺省时补 TXT。
func TestRecordContextExplicitRecord(t *testing.T) {
	body := `
return {
  present = function(ctx)
    return {
      name = ctx.record.name,
      fqdn = ctx.record.fqdn,
      type = ctx.record.type,
      value = ctx.record.value,
      zone = ctx.record.zone,
      relative_name = ctx.record.relative_name,
      ttl = ctx.record.ttl,
    }
  end,
}
`
	table, err := executeRecordScript(t, body, map[string]any{
		"record_name":          "_acme-challenge.sub.example.com",
		"record_value":         "record-value",
		"record_type":          "cname",
		"record_zone":          "example.com",
		"record_relative_name": "_acme-challenge.sub",
		"record_ttl":           300,
	})
	if err != nil {
		t.Fatalf("Execute() 出错: %v", err)
	}
	assertRecordField(t, table, "name", "_acme-challenge.sub.example.com")
	assertRecordField(t, table, "fqdn", "_acme-challenge.sub.example.com.")
	assertRecordField(t, table, "type", "CNAME")
	assertRecordField(t, table, "value", "record-value")
	assertRecordField(t, table, "zone", "example.com")
	assertRecordField(t, table, "relative_name", "_acme-challenge.sub")
	assertRecordNumber(t, table, "ttl", 300)
}

// TestRecordGetExplicitRecord 验证 lactssl.record.get 返回完整记录表，
// 并且与 ctx.record 是同一张表。
func TestRecordGetExplicitRecord(t *testing.T) {
	body := `
return {
  present = function(ctx)
    local record, err = lactssl.record.get(ctx)
    if not record then
      return nil, err
    end
    return {
      same = tostring(record == ctx.record),
      name = record.name,
      type = record.type,
      value = record.value,
      zone = record.zone,
      relative_name = record.relative_name,
      ttl = record.ttl,
    }
  end,
}
`
	table, err := executeRecordScript(t, body, map[string]any{
		"record_name":          "custom.example.com.",
		"record_value":         "custom-value",
		"record_zone":          "example.com",
		"record_relative_name": "custom",
		"record_ttl":           60,
	})
	if err != nil {
		t.Fatalf("Execute() 出错: %v", err)
	}
	assertRecordField(t, table, "same", "true")
	assertRecordField(t, table, "name", "custom.example.com.")
	assertRecordField(t, table, "type", "TXT")
	assertRecordField(t, table, "value", "custom-value")
	assertRecordField(t, table, "zone", "example.com")
	assertRecordField(t, table, "relative_name", "custom")
	assertRecordNumber(t, table, "ttl", 60)
}

// TestRecordGetMissingRecordErrors 验证没有 record 上下文时返回 nil 与明确错误。
func TestRecordGetMissingRecordErrors(t *testing.T) {
	body := `
return {
  present = function(ctx)
    local record, err = lactssl.record.get({})
    if record then
      return { unexpected = "record" }
    end
    return nil, err
  end,
}
`
	_, err := executeRecordScript(t, body, map[string]any{
		"domain":   "example.com",
		"key_auth": "key-auth",
	})
	if err == nil {
		t.Fatal("Execute() 错误 = nil, 期望缺少 ctx.record 的报错")
	}
	if !strings.Contains(err.Error(), "ctx.record") {
		t.Fatalf("Execute() 错误 = %v, 期望提到 ctx.record", err)
	}
}

// TestRecordIsCNAME 验证 lactssl.record.is_cname 对 CNAME（大小写不敏感）
// 返回 true，其它类型返回 false。
func TestRecordIsCNAME(t *testing.T) {
	body := `
return {
  present = function(ctx)
    return { is_cname = tostring(lactssl.record.is_cname(ctx)) }
  end,
}
`
	cases := []struct {
		name       string
		recordType string
		want       string
	}{
		{name: "uppercase", recordType: "CNAME", want: "true"},
		{name: "lowercase", recordType: "cname", want: "true"},
		{name: "mixedcase", recordType: "CnAmE", want: "true"},
		{name: "txt", recordType: "TXT", want: "false"},
		{name: "default type", want: "false"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := map[string]any{
				"record_name":  "_acme-challenge.example.com",
				"record_value": "value",
			}
			if tc.recordType != "" {
				request["record_type"] = tc.recordType
			}
			table, err := executeRecordScript(t, body, request)
			if err != nil {
				t.Fatalf("Execute() 出错: %v", err)
			}
			assertRecordField(t, table, "is_cname", tc.want)
		})
	}
}

// TestRecordIsCNAMEDefaultsFalse 验证缺少 ctx.record 或参数不是 table 时
// 返回 false 而不是报错。
func TestRecordIsCNAMEDefaultsFalse(t *testing.T) {
	body := `
return {
  present = function(ctx)
    return {
      empty = tostring(lactssl.record.is_cname({})),
      not_table = tostring(lactssl.record.is_cname("x")),
    }
  end,
}
`
	table, err := executeRecordScript(t, body, map[string]any{
		"domain":   "example.com",
		"key_auth": "key-auth",
	})
	if err != nil {
		t.Fatalf("Execute() 出错: %v", err)
	}
	assertRecordField(t, table, "empty", "false")
	assertRecordField(t, table, "not_table", "false")
}

// TestChallengeFiveArgsWithNilRecordMatchesStandard 覆盖官方脚本改造后的调用方式：
// ctx.record_* 在普通 ACME 流程中为 nil，仍应回退到标准 _acme-challenge 计算。
func TestChallengeFiveArgsWithNilRecordMatchesStandard(t *testing.T) {
	body := `
return {
  present = function(ctx)
    local record = lactssl.acme.challenge(ctx.domain, ctx.key_auth, ctx.record_name, ctx.record_value, ctx.record_type)
    return { fqdn = record.fqdn, value = record.value, type = record.type }
  end,
}
`
	const keyAuth = "key-auth"
	table, err := executeRecordScript(t, body, map[string]any{
		"domain":   "example.com",
		"key_auth": keyAuth,
	})
	if err != nil {
		t.Fatalf("Execute() 出错: %v", err)
	}
	sum := sha256.Sum256([]byte(keyAuth))
	assertRecordField(t, table, "fqdn", "_acme-challenge.example.com.")
	assertRecordField(t, table, "value", base64.RawURLEncoding.EncodeToString(sum[:]))
	assertRecordField(t, table, "type", "TXT")
}

func TestChallengeRecordNameRequiresValue(t *testing.T) {
	body := `
return {
  present = function(ctx)
    local record = lactssl.acme.challenge(ctx.domain, ctx.key_auth, "custom.example.com", "", "TXT")
    return { fqdn = record.fqdn }
  end,
}
`
	_, err := executeRecordScript(t, body, map[string]any{
		"domain":   "example.com",
		"key_auth": "key-auth",
	})
	if err == nil {
		t.Fatal("Execute() 错误 = nil, 期望 record_value 为空的报错")
	}
	if !strings.Contains(err.Error(), "record_value") {
		t.Fatalf("Execute() 错误 = %v, 期望提到 record_value", err)
	}
}
