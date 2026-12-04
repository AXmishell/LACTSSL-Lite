local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "PushMe",
  version = "1.0.0",
  channels = {
    {
      id = "pushme",
      name = "PushMe",
      fields = {
        { key = "url", label_key = "notifications.fieldServerUrl", type = "text", default = "https://push.i-i.me" },
        { key = "push_key", label_key = "notifications.fieldPushKey", type = "password", secret = true, required = true },
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local key = lactssl.cfg.string(cfg, "push_key", "")
  if key == "" then
    return nil, "pushme not configured"
  end
  local base = lactssl.util.trim_right(lactssl.cfg.string(cfg, "url", "https://push.i-i.me"), "/")
  local endpoint = base .. "/" .. lactssl.encoding.url_path_escape(key)
  return lactssl.notify.send_form(endpoint, {
    title = ctx.title or "",
    content = ctx.body or "",
  }, nil)
end

return plugin
