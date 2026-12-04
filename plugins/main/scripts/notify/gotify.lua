local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "Gotify",
  version = "1.0.0",
  channels = {
    {
      id = "gotify",
      name = "Gotify",
      fields = {
        { key = "url", label_key = "notifications.fieldServerUrl", type = "text", required = true },
        { key = "token", label_key = "notifications.fieldToken", type = "password", secret = true, required = true },
        { key = "priority", label_key = "notifications.fieldPriority", type = "number", default = "5" },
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
