-- lactssl-plugin-files: {}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "notify",
  id = "pushme",
  name = "PushMe",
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
            default = "https://push.i-i.me",
            key = "url",
            label_key = "notifications.fieldServerUrl",
            type = "text",
          },
          {
            key = "push_key",
            label_key = "notifications.fieldPushKey",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "pushme",
        name = "PushMe",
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
