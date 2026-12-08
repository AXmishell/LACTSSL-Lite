-- lactssl-plugin-files: {}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "notify",
  id = "igot",
  name = "iGot",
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
            key = "key",
            label_key = "notifications.fieldKey",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "igot",
        name = "iGot",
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
