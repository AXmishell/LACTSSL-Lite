local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "WeCom Smart",
  version = "1.0.0",
  channels = {
    {
      id = "wecom_smart",
      name = "WeCom Smart",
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
    return nil, "wecom_smart not configured"
  end
  return lactssl.notify.send_json(endpoint, {
    title = ctx.title or "",
    content = ctx.body or "",
  }, lactssl.notify.bearer(lactssl.cfg.string(cfg, "token", "")))
end

return plugin
