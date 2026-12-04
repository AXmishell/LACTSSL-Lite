local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "ntfy",
  version = "1.0.0",
  channels = {
    {
      id = "ntfy",
      name = "ntfy",
      fields = {
        { key = "url", label_key = "notifications.fieldServerUrl", type = "text", default = "https://ntfy.sh" },
        { key = "topic", label_key = "notifications.fieldTopic", type = "text", required = true },
        { key = "token", label_key = "notifications.fieldToken", type = "password", secret = true },
        { key = "priority", label_key = "notifications.fieldPriority", type = "number", default = "3" },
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
