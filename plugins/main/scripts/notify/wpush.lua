local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "WPush",
  version = "1.0.0",
  channels = {
    {
      id = "wpush",
      name = "WPush",
      fields = {
        { key = "url", label_key = "notifications.fieldUrl", type = "text", required = true },
        { key = "token", label_key = "notifications.fieldToken", type = "password", secret = true },
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local endpoint = lactssl.cfg.string(cfg, "url", "")
  if endpoint == "" then
    return nil, "wpush not configured"
  end
  return lactssl.notify.send_json(endpoint, {
    title = ctx.title or "",
    content = ctx.body or "",
  }, lactssl.notify.bearer(lactssl.cfg.string(cfg, "token", "")))
end

return plugin
