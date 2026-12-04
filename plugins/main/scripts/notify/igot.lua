local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "iGot",
  version = "1.0.0",
  channels = {
    {
      id = "igot",
      name = "iGot",
      fields = {
        { key = "key", label_key = "notifications.fieldKey", type = "password", secret = true, required = true },
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local key = lactssl.cfg.string(cfg, "key", "")
  if key == "" then
    return nil, "igot not configured"
  end
  local endpoint = "https://push.hellyw.com/" .. lactssl.encoding.url_path_escape(key)
  return lactssl.notify.send_form(endpoint, {
    title = ctx.title or "",
    content = ctx.body or "",
  }, nil)
end

return plugin
