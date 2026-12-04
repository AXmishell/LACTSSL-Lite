package luaplugin

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	glua "github.com/yuin/gopher-lua"
)

// luaToGo 把 Lua 值转换为 encoding/json 可编码的 Go 值。
//
// 表类型的判定规则：
//   - 只有 1..n 连续整数键：数组；
//   - 空表：默认数组，可用 lactssl.json.object{} 显式标记为对象；
//   - 其余：对象，数字键转成字符串。
//
// Lua 5.1 只有 double，超过 2^53 的整数会丢精度；插件协议要求这类 ID
// 使用字符串传递。
func luaToGo(value glua.LValue) any {
	return luaToGoDepth(value, make(map[*glua.LTable]bool), 0)
}

func luaToGoDepth(value glua.LValue, seen map[*glua.LTable]bool, depth int) any {
	if depth > 64 {
		return nil
	}
	switch item := value.(type) {
	case *glua.LNilType:
		return nil
	case glua.LBool:
		return bool(item)
	case glua.LString:
		return string(item)
	case glua.LNumber:
		return float64(item)
	case *glua.LTable:
		if seen[item] {
			return nil
		}
		seen[item] = true
		defer delete(seen, item)
		return tableToGo(item, seen, depth+1)
	default:
		return nil
	}
}

func tableToGo(table *glua.LTable, seen map[*glua.LTable]bool, depth int) any {
	length := table.Len()
	count := 0
	isArray := true
	table.ForEach(func(key, _ glua.LValue) {
		count++
		number, ok := key.(glua.LNumber)
		if !ok {
			isArray = false
			return
		}
		index := int(number)
		if float64(index) != float64(number) || index < 1 || index > length {
			isArray = false
		}
	})
	if count == 0 {
		if meta, ok := table.Metatable.(*glua.LTable); ok && glua.LVAsBool(meta.RawGetString("__json_object")) {
			return map[string]any{}
		}
		return []any{}
	}
	if isArray {
		out := make([]any, 0, length)
		for i := 1; i <= length; i++ {
			out = append(out, luaToGoDepth(table.RawGetInt(i), seen, depth))
		}
		return out
	}
	out := make(map[string]any, count)
	table.ForEach(func(key, value glua.LValue) {
		switch item := key.(type) {
		case glua.LString:
			out[string(item)] = luaToGoDepth(value, seen, depth)
		case glua.LNumber:
			out[strconv.FormatFloat(float64(item), 'f', -1, 64)] = luaToGoDepth(value, seen, depth)
		}
	})
	return out
}

// goToLua 把 JSON 解码后的 Go 值转换为 Lua 值。
func goToLua(L *glua.LState, value any) glua.LValue {
	switch item := value.(type) {
	case nil:
		return glua.LNil
	case bool:
		return glua.LBool(item)
	case string:
		return glua.LString(item)
	case float64:
		return glua.LNumber(item)
	case float32:
		return glua.LNumber(item)
	case int:
		return glua.LNumber(item)
	case int64:
		return glua.LNumber(item)
	case json.Number:
		if number, err := item.Float64(); err == nil {
			return glua.LNumber(number)
		}
		return glua.LString(item.String())
	case []any:
		table := L.NewTable()
		for index, value := range item {
			table.RawSetInt(index+1, goToLua(L, value))
		}
		return table
	case []string:
		table := L.NewTable()
		for index, value := range item {
			table.RawSetInt(index+1, glua.LString(value))
		}
		return table
	case map[string]any:
		table := L.NewTable()
		for key, value := range item {
			table.RawSetString(key, goToLua(L, value))
		}
		return table
	case map[string]string:
		table := L.NewTable()
		for key, value := range item {
			table.RawSetString(key, glua.LString(value))
		}
		return table
	default:
		// 兜底走 JSON 往返，保证自定义结构也能进入 Lua。
		data, err := json.Marshal(item)
		if err != nil {
			return glua.LNil
		}
		var generic any
		decoder := json.NewDecoder(strings.NewReader(string(data)))
		decoder.UseNumber()
		if err := decoder.Decode(&generic); err != nil {
			return glua.LNil
		}
		return goToLua(L, generic)
	}
}

func decodeJSONToLua(L *glua.LState, text string) (glua.LValue, error) {
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return glua.LNil, err
	}
	return goToLua(L, value), nil
}

func encodeLuaToJSON(value glua.LValue) ([]byte, error) {
	data, err := json.Marshal(luaToGo(value))
	if err != nil {
		return nil, fmt.Errorf("JSON 编码失败: %w", err)
	}
	return data, nil
}

// marshalLuaJSON 把 Lua 值编码为 JSON 字符串；失败时返回 Lua error。
func marshalLuaJSON(L *glua.LState, value glua.LValue) string {
	data, err := encodeLuaToJSON(value)
	if err != nil {
		L.RaiseError("%s", err.Error())
		return ""
	}
	return string(data)
}
