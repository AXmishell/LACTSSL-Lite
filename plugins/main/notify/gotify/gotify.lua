-- lactssl-plugin-files: {}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "notify",
  id = "gotify",
  name = "Gotify",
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
            key = "url",
            label_key = "notifications.fieldServerUrl",
            required = true,
            type = "text",
          },
          {
            key = "token",
            label_key = "notifications.fieldToken",
            required = true,
            secret = true,
            type = "password",
          },
          {
            default = "5",
            key = "priority",
            label_key = "notifications.fieldPriority",
            type = "number",
          },
        },
        id = "gotify",
        name = "Gotify",
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local base = lactssl.cfg.string(cfg, "url", "")
  local token = lactssl.cfg.string(cfg, "token", "")
  if base == "" or token == "" then
    return nil, "gotify not configured"
  end
  local priority = lactssl.cfg.int(cfg, "priority", 5)
  if priority < 0 or priority > 10 then priority = 5 end
  local endpoint = lactssl.util.trim_right(base, "/") .. "/message?token=" .. lactssl.encoding.url_encode(token)
  return lactssl.notify.send_json(endpoint, {
    title = ctx.title or "",
    message = ctx.body or "",
    priority = priority,
  }, nil)
end

return plugin
