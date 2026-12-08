-- lactssl-plugin-files: {}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "notify",
  id = "telegram",
  name = "Telegram",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "notifier", version = "1", methods = { "send" } },
  },
  permissions = { "notify:send", "network:https" },
  metadata = {
    channels = {
      {
        id = "telegram",
        name = "Telegram",
        fields = {
          { key = "bot_token", label_key = "notifications.fieldBotToken", type = "password", secret = true, required = true },
          { key = "chat_id", label_key = "notifications.fieldChatId", type = "text", required = true },
        },
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local token = lactssl.cfg.string(cfg, "bot_token", "")
  local chatID = lactssl.cfg.string(cfg, "chat_id", "")
  if token == "" or chatID == "" then
    return nil, "telegram not configured"
  end
  local endpoint = "https://api.telegram.org/bot" .. token .. "/sendMessage"
  return lactssl.notify.send_json(endpoint, {
    chat_id = chatID,
    text = lactssl.util.truncate_runes(lactssl.util.channel_message(ctx.title or "", ctx.body or ""), 4000),
    disable_web_page_preview = true,
  }, nil)
end

return plugin
