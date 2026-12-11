package notifyplugin

// 内置通知渠道 ID。该列表用于构建工具生成 manifest 与元数据校验，
// 与内嵌的 Lua 通知脚本保持一致。新增渠道时同步更新本文件。
var builtinChannelIDList = []string{
	"bark",
	"chronocat",
	"custom",
	"dingtalk",
	"feishu",
	"gocqhttp",
	"gotify",
	"igot",
	"ntfy",
	"openilink",
	"pushdeer",
	"pushme",
	"pushplus",
	"serverchan",
	"synology_chat",
	"telegram",
	"wecom_app",
	"wecom_bot",
	"wecom_smart",
	"weplus",
	"wpush",
	"wxpusher",
	"wxpusher_spt",
}

// BuiltinChannelIDList 返回内置通知渠道 ID 列表的副本。
func BuiltinChannelIDList() []string {
	out := make([]string, len(builtinChannelIDList))
	copy(out, builtinChannelIDList)
	return out
}
