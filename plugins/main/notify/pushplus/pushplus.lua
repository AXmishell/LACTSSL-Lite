-- lactssl-plugin-files: {}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "notify",
  id = "pushplus",
  name = "PushPlus",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "notifier", version = "1", methods = { "send" } },
  },
  permissions = { "network:http", "network:https", "network:private", "notify:send" },
  metadata = {
    channels = {
      {
        fields = {
          {
            key = "token",
            label_key = "notifications.fieldToken",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "topic",
            label_key = "notifications.fieldTopic",
            type = "text",
          },
        },
        id = "pushplus",
        name = "PushPlus",
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local token = lactssl.cfg.string(cfg, "token", "")
  if token == "" then
    return nil, "pushplus not configured"
  end
  local payload = {
    token = token,
    title = ctx.title or "",
    content = lactssl.util.escape_markdown(ctx.body or ""),
    template = "markdown",
  }
  local topic = lactssl.cfg.string(cfg, "topic", "")
  if topic ~= "" then payload.topic = topic end
  return lactssl.notify.send_json("https://www.pushplus.plus/send", payload, nil)
end

return plugin
