package luaplugin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"

	glua "github.com/yuin/gopher-lua"

	"lactssl/internal/plugin/sdk/outbound"
)

func (r *runtime) httpModule(L *glua.LState) *glua.LTable {
	module := L.NewTable()
	module.RawSetString("request", L.NewFunction(safeFunction(func(L *glua.LState) int {
		table := L.CheckTable(1)
		response, err := r.doHTTP(L, table)
		if err != nil {
			L.Push(glua.LNil)
			L.Push(glua.LString(errorText(err)))
			return 2
		}
		L.Push(response)
		return 1
	})))
	module.RawSetString("multipart", L.NewFunction(safeFunction(func(L *glua.LState) int {
		table := L.CheckTable(1)
		response, err := r.doMultipart(L, table)
		if err != nil {
			L.Push(glua.LNil)
			L.Push(glua.LString(errorText(err)))
			return 2
		}
		L.Push(response)
		return 1
	})))
	return module
}

// doMultipart 发送 multipart/form-data 请求，供面板/DSM 等需要文件上传的接口使用。
func (r *runtime) doMultipart(L *glua.LState, table *glua.LTable) (glua.LValue, error) {
	endpoint := cfgString(L, table, "url", "")
	if endpoint == "" {
		return glua.LNil, fmt.Errorf("http.multipart 缺少 url")
	}
	if err := r.checkURLPermission(endpoint); err != nil {
		return glua.LNil, err
	}
	if err := outbound.ValidateServiceURL(endpoint); err != nil {
		return glua.LNil, err
	}
	if !r.config.AllowPrivateNetwork {
		allowed, err := publicOnly(endpoint)
		if err != nil {
			return glua.LNil, err
		}
		if !allowed {
			return glua.LNil, fmt.Errorf("脚本未声明私网访问权限: %s", outbound.RedactURL(endpoint))
		}
	}
	method := strings.ToUpper(cfgString(L, table, "method", http.MethodPost))
	headers := tableStringMap(L, table.RawGetString("headers"))
	fields := tableStringMap(L, table.RawGetString("fields"))
	timeout := time.Duration(cfgInt(L, table, "timeout_ms", 30000)) * time.Millisecond
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	if timeout > 120*time.Second {
		timeout = 120 * time.Second
	}

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for key, value := range fields {
		if err := writer.WriteField(key, value); err != nil {
			return glua.LNil, err
		}
	}
	if files, ok := table.RawGetString("files").(*glua.LTable); ok {
		for i := 1; i <= files.Len(); i++ {
			item, ok := files.RawGetInt(i).(*glua.LTable)
			if !ok {
				continue
			}
			field := cfgString(L, item, "field", "")
			filename := cfgString(L, item, "filename", field)
			content := cfgString(L, item, "content", "")
			contentType := cfgString(L, item, "content_type", "application/octet-stream")
			if field == "" || filename == "" || content == "" {
				continue
			}
			header := textproto.MIMEHeader{}
			header.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, field, filename))
			header.Set("Content-Type", contentType)
			part, err := writer.CreatePart(header)
			if err != nil {
				return glua.LNil, err
			}
			if _, err := part.Write([]byte(content)); err != nil {
				return glua.LNil, err
			}
		}
	}
	if err := writer.Close(); err != nil {
		return glua.LNil, err
	}

	reqCtx := L.Context()
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(reqCtx, timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(reqCtx, method, endpoint, &body)
	if err != nil {
		return glua.LNil, err
	}
	request.Header.Set("Content-Type", writer.FormDataContentType())
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	request.Header.Set("User-Agent", "LACTSSL-Lite-Lua-Plugin/1")
	client := outbound.NewClient(timeout, cfgBool(table, "skip_verify"))
	response, err := client.Do(request)
	if err != nil {
		return glua.LNil, fmt.Errorf("%s", outbound.SafeError(err))
	}
	defer response.Body.Close()
	limit := r.config.MaxResponseBytes
	data, readErr := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if readErr != nil {
		return glua.LNil, readErr
	}
	truncated := false
	if int64(len(data)) > limit {
		data = data[:limit]
		truncated = true
	}
	result := L.NewTable()
	result.RawSetString("status", glua.LNumber(response.StatusCode))
	result.RawSetString("ok", glua.LBool(response.StatusCode >= 200 && response.StatusCode < 300))
	result.RawSetString("body", glua.LString(string(data)))
	result.RawSetString("truncated", glua.LBool(truncated))
	result.RawSetString("headers", luaHeaders(L, response.Header))
	return result, nil
}

func (r *runtime) doHTTP(L *glua.LState, table *glua.LTable) (glua.LValue, error) {
	endpoint := cfgString(L, table, "url", "")
	if endpoint == "" {
		return glua.LNil, fmt.Errorf("http.request 缺少 url")
	}
	if err := r.checkURLPermission(endpoint); err != nil {
		return glua.LNil, err
	}
	if err := outbound.ValidateServiceURL(endpoint); err != nil {
		return glua.LNil, err
	}
	if !r.config.AllowPrivateNetwork {
		allowed, err := publicOnly(endpoint)
		if err != nil {
			return glua.LNil, err
		}
		if !allowed {
			return glua.LNil, fmt.Errorf("脚本未声明私网访问权限: %s", outbound.RedactURL(endpoint))
		}
	}

	method := strings.ToUpper(cfgString(L, table, "method", ""))
	headers := tableStringMap(L, table.RawGetString("headers"))
	query := tableStringMap(L, table.RawGetString("query"))
	form := tableStringMap(L, table.RawGetString("form"))
	bodyText := cfgString(L, table, "body", "")
	contentType := cfgString(L, table, "content_type", "")
	hasJSON := table.RawGetString("json") != glua.LNil
	hasForm := table.RawGetString("form") != glua.LNil

	var body []byte
	switch {
	case hasJSON && hasForm:
		return glua.LNil, fmt.Errorf("http.request 不能同时设置 json 与 form")
	case hasJSON:
		data, err := json.Marshal(luaToGo(table.RawGetString("json")))
		if err != nil {
			return glua.LNil, err
		}
		body = data
		if contentType == "" {
			contentType = "application/json"
		}
	case hasForm:
		values := url.Values{}
		for key, value := range form {
			values.Set(key, value)
		}
		body = []byte(values.Encode())
		if contentType == "" {
			contentType = "application/x-www-form-urlencoded"
		}
	default:
		body = []byte(bodyText)
	}
	if method == "" {
		if len(body) > 0 {
			method = http.MethodPost
		} else {
			method = http.MethodGet
		}
	}

	parsed, err := url.Parse(endpoint)
	if err != nil {
		return glua.LNil, fmt.Errorf("无效 URL: %s", outbound.RedactURL(endpoint))
	}
	if len(query) > 0 {
		values := parsed.Query()
		for key, value := range query {
			values.Set(key, value)
		}
		parsed.RawQuery = values.Encode()
	}

	timeout := time.Duration(cfgInt(L, table, "timeout_ms", 15000)) * time.Millisecond
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if timeout > 120*time.Second {
		timeout = 120 * time.Second
	}
	reqCtx := L.Context()
	if reqCtx == nil {
		reqCtx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(reqCtx, timeout)
	defer cancel()

	request, err := http.NewRequestWithContext(reqCtx, method, parsed.String(), bytes.NewReader(body))
	if err != nil {
		return glua.LNil, err
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	request.Header.Set("User-Agent", "LACTSSL-Lite-Lua-Plugin/1")

	client := outbound.NewClient(timeout, cfgBool(table, "skip_verify"))
	response, err := client.Do(request)
	if err != nil {
		return glua.LNil, fmt.Errorf("%s", outbound.SafeError(err))
	}
	defer response.Body.Close()

	limit := r.config.MaxResponseBytes
	if custom := cfgInt(L, table, "max_response_bytes", 0); custom > 0 {
		limit = int64(custom)
	}
	data, readErr := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if readErr != nil {
		return glua.LNil, readErr
	}
	truncated := false
	if int64(len(data)) > limit {
		data = data[:limit]
		truncated = true
	}

	result := L.NewTable()
	result.RawSetString("status", glua.LNumber(response.StatusCode))
	result.RawSetString("ok", glua.LBool(response.StatusCode >= 200 && response.StatusCode < 300))
	result.RawSetString("body", glua.LString(string(data)))
	result.RawSetString("truncated", glua.LBool(truncated))
	result.RawSetString("headers", luaHeaders(L, response.Header))
	return result, nil
}

func luaHeaders(L *glua.LState, header http.Header) *glua.LTable {
	table := L.NewTable()
	for key, values := range header {
		table.RawSetString(strings.ToLower(key), glua.LString(strings.Join(values, ", ")))
	}
	return table
}

func tableStringMap(L *glua.LState, value glua.LValue) map[string]string {
	table, ok := value.(*glua.LTable)
	if !ok {
		return nil
	}
	out := make(map[string]string, table.Len())
	table.ForEach(func(key, value glua.LValue) {
		text := strings.TrimSpace(key.String())
		if text == "" {
			return
		}
		switch item := value.(type) {
		case glua.LString:
			out[text] = string(item)
		case glua.LNumber:
			out[text] = strconv.FormatFloat(float64(item), 'f', -1, 64)
		case glua.LBool:
			out[text] = strconv.FormatBool(bool(item))
		case *glua.LTable:
			values := make([]string, 0, item.Len())
			for i := 1; i <= item.Len(); i++ {
				values = append(values, item.RawGetInt(i).String())
			}
			out[text] = strings.Join(values, ", ")
		default:
			out[text] = value.String()
		}
	})
	return out
}

// publicOnly 判断 URL 是否只解析到公网地址。
// checkURLPermission 在 v2 契约模式下按 URL 协议校验网络权限。
// 旧脚本没有权限声明，保持原有行为。
func (r *runtime) checkURLPermission(endpoint string) error {
	if !r.config.ContractMode() {
		return nil
	}
	parsed, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return fmt.Errorf("解析 URL 失败: %w", err)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http":
		if !r.config.HasPermission("network:http") {
			return fmt.Errorf("脚本未声明 network:http 权限: %s", outbound.RedactURL(endpoint))
		}
	case "https":
		if !r.config.HasPermission("network:https") {
			return fmt.Errorf("脚本未声明 network:https 权限: %s", outbound.RedactURL(endpoint))
		}
	default:
		return fmt.Errorf("不支持的 URL 协议: %q", parsed.Scheme)
	}
	return nil
}

func publicOnly(endpoint string) (bool, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return false, err
	}
	host := strings.Trim(parsed.Hostname(), "[]")
	if host == "" {
		return false, fmt.Errorf("URL 缺少主机名")
	}
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsLoopback() && !ip.IsPrivate(), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		// 解析失败交给实际请求报错，避免把临时 DNS 故障误判为权限问题。
		return true, nil
	}
	for _, address := range addresses {
		if address.IP.IsLoopback() || address.IP.IsPrivate() {
			return false, nil
		}
	}
	return true, nil
}
