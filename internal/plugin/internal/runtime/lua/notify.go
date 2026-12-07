package luaplugin

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	glua "github.com/yuin/gopher-lua"

	"lactssl/internal/plugin/sdk/outbound"
)

func notifyModule(L *glua.LState) *glua.LTable {
	module := L.NewTable()
	module.RawSetString("send_json", L.NewFunction(safeFunction(func(L *glua.LState) int {
		endpoint := L.CheckString(1)
		payload := L.Get(2)
		headers := tableStringMap(L, L.Get(3))
		data, err := json.Marshal(luaToGo(payload))
		if err != nil {
			return pushError(L, err)
		}
		body, err := notifyHTTP(http.MethodPost, endpoint, data, "application/json", headers)
		if err != nil {
			return pushError(L, err)
		}
		if err := checkNotifyResponse(body, true); err != nil {
			return pushError(L, err)
		}
		L.Push(glua.LTrue)
		return 1
	})))
	module.RawSetString("send_form", L.NewFunction(safeFunction(func(L *glua.LState) int {
		endpoint := L.CheckString(1)
		values := url.Values{}
		for key, value := range tableStringMap(L, L.Get(2)) {
			values.Set(key, value)
		}
		headers := tableStringMap(L, L.Get(3))
		body, err := notifyHTTP(http.MethodPost, endpoint, []byte(values.Encode()), "application/x-www-form-urlencoded", headers)
		if err != nil {
			return pushError(L, err)
		}
		if err := checkNotifyResponse(body, false); err != nil {
			return pushError(L, err)
		}
		L.Push(glua.LTrue)
		return 1
	})))
	module.RawSetString("send_text", L.NewFunction(safeFunction(func(L *glua.LState) int {
		method := strings.ToUpper(L.OptString(4, http.MethodPost))
		endpoint := L.CheckString(1)
		body := L.CheckString(2)
		contentType := L.OptString(3, "text/plain")
		headers := tableStringMap(L, L.Get(5))
		_, err := notifyHTTP(method, endpoint, []byte(body), contentType, headers)
		if err != nil {
			return pushError(L, err)
		}
		L.Push(glua.LTrue)
		return 1
	})))
	module.RawSetString("check_response", L.NewFunction(safeFunction(func(L *glua.LState) int {
		if err := checkNotifyResponse([]byte(L.CheckString(1)), L.OptBool(2, false)); err != nil {
			return pushError(L, err)
		}
		L.Push(glua.LTrue)
		return 1
	})))
	module.RawSetString("bearer", L.NewFunction(safeFunction(func(L *glua.LState) int {
		token := strings.TrimSpace(L.OptString(1, ""))
		if token == "" {
			L.Push(glua.LNil)
			return 1
		}
		table := L.NewTable()
		table.RawSetString("Authorization", glua.LString("Bearer "+token))
		L.Push(table)
		return 1
	})))
	module.RawSetString("content_type_json", L.NewFunction(safeFunction(func(L *glua.LState) int {
		table := L.NewTable()
		table.RawSetString("Content-Type", glua.LString("application/json"))
		L.Push(table)
		return 1
	})))
	return module
}

func pushError(L *glua.LState, err error) int {
	L.Push(glua.LNil)
	L.Push(glua.LString(errorText(err)))
	return 2
}

func notifyHTTP(method, endpoint string, payload []byte, contentType string, headers map[string]string) ([]byte, error) {
	if err := outbound.ValidateServiceURL(endpoint); err != nil {
		return nil, err
	}
	request, err := http.NewRequest(method, endpoint, strings.NewReader(string(payload)))
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	request.Header.Set("User-Agent", "LACTSSL-Lite-Lua-Plugin/1")
	response, err := outbound.NewClient(15*time.Second, false).Do(request)
	if err != nil {
		return nil, fmt.Errorf("%s", outbound.SafeError(err))
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		text := strings.TrimSpace(string(body))
		if text == "" {
			text = response.Status
		}
		return nil, fmt.Errorf("%s", text)
	}
	return body, nil
}

// checkNotifyResponse 识别 HTTP 200 里的业务错误，避免静默丢通知。
func checkNotifyResponse(body []byte, requireJSON bool) error {
	text := strings.TrimSpace(string(body))
	if text == "" {
		return nil
	}
	lower := strings.ToLower(text)
	if lower == "ok" || lower == "success" || lower == "true" {
		return nil
	}
	var object map[string]any
	if err := json.Unmarshal(body, &object); err != nil {
		if requireJSON {
			return fmt.Errorf("invalid JSON response: %s", truncateText(text, 200))
		}
		return nil
	}
	if len(object) == 0 {
		return nil
	}
	if value, ok := object["ok"].(bool); ok && !value {
		return businessError(object, "ok=false")
	}
	if value, ok := object["success"].(bool); ok && !value {
		return businessError(object, "success=false")
	}
	if value, exists := object["errcode"]; exists {
		if number, ok := numberValue(value); ok && number != 0 {
			return businessError(object, "errcode")
		}
	}
	if value, exists := object["retcode"]; exists {
		if number, ok := numberValue(value); ok && number != 0 {
			return businessError(object, "retcode")
		}
	}
	if value, exists := object["code"]; exists {
		if number, ok := numberValue(value); ok {
			if number != 0 && number != 1 && number != 200 && number != 1000 {
				return businessError(object, "code")
			}
		}
	}
	if value, ok := object["status"].(string); ok {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "error", "failed", "fail":
			return businessError(object, "status")
		}
	}
	if value, exists := object["error"]; exists && value != nil {
		if text, ok := value.(string); ok && strings.TrimSpace(text) != "" {
			return fmt.Errorf("%s", truncateText(text, 200))
		}
	}
	return nil
}

func businessError(object map[string]any, field string) error {
	for _, key := range []string{"errmsg", "message", "msg", "description", "error"} {
		if text, ok := object[key].(string); ok && strings.TrimSpace(text) != "" {
			return fmt.Errorf("%s", truncateText(text, 200))
		}
	}
	if text, ok := object[field].(string); ok && strings.TrimSpace(text) != "" {
		return fmt.Errorf("%s", text)
	}
	return fmt.Errorf("%s", field)
}

func numberValue(value any) (float64, bool) {
	switch item := value.(type) {
	case float64:
		return item, true
	case json.Number:
		number, err := item.Float64()
		return number, err == nil
	case string:
		number, err := strconv.ParseFloat(strings.TrimSpace(item), 64)
		return number, err == nil
	}
	return 0, false
}

func truncateText(value string, limit int) string {
	if limit <= 0 || len(value) <= limit {
		return value
	}
	return value[:limit] + "..."
}
