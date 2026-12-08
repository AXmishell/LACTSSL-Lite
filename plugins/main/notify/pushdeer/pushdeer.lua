-- lactssl-plugin-files: {}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "notify",
  id = "pushdeer",
  name = "PushDeer",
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
            default = "https://api2.pushdeer.com",
            key = "url",
            label_key = "notifications.fieldServerUrl",
            type = "text",
          },
          {
            key = "pushkey",
            label_key = "notifications.fieldPushKey",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "pushdeer",
        name = "PushDeer",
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
