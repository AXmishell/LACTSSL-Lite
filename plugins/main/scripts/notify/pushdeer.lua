local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "PushDeer",
  version = "1.0.0",
  channels = {
    {
      id = "pushdeer",
      name = "PushDeer",
      fields = {
        { key = "url", label_key = "notifications.fieldServerUrl", type = "text", default = "https://api2.pushdeer.com" },
        { key = "pushkey", label_key = "notifications.fieldPushKey", type = "password", secret = true, required = true },
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local key = lactssl.cfg.string(cfg, "pushkey", "")
  if key == "" then
    return nil, "pushdeer not configured"
  end
  local endpoint = lactssl.util.trim_right(lactssl.cfg.string(cfg, "url", "https://api2.pushdeer.com"), "/") .. "/message/push"
  return lactssl.notify.send_form(endpoint, {
    pushkey = key,
    text = ctx.title or "",
    desp = ctx.body or "",
  }, nil)
end

return plugin
