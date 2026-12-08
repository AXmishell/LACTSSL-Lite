-- lactssl-plugin-files: {}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "notify",
  id = "ntfy",
  name = "ntfy",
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
            default = "https://ntfy.sh",
            key = "url",
            label_key = "notifications.fieldServerUrl",
            type = "text",
          },
          {
            key = "topic",
            label_key = "notifications.fieldTopic",
            required = true,
            type = "text",
          },
          {
            key = "token",
            label_key = "notifications.fieldToken",
            secret = true,
            type = "password",
          },
          {
            default = "3",
            key = "priority",
            label_key = "notifications.fieldPriority",
            type = "number",
          },
        },
        id = "ntfy",
        name = "ntfy",
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local topic = lactssl.cfg.string(cfg, "topic", "")
  if topic == "" then
    return nil, "ntfy not configured"
  end
  local base = lactssl.util.trim_right(lactssl.cfg.string(cfg, "url", "https://ntfy.sh"), "/")
  local headers = {
    ["Title"] = ctx.title or "",
    ["Priority"] = tostring(lactssl.cfg.int(cfg, "priority", 3)),
  }
  local token = lactssl.cfg.string(cfg, "token", "")
  if token ~= "" then headers["Authorization"] = "Bearer " .. token end
  local endpoint = base .. "/" .. lactssl.encoding.url_path_escape(topic)
  return lactssl.notify.send_text(endpoint, ctx.body or "", "text/plain", "POST", headers)
end

return plugin
