-- lactssl-plugin-files: {}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "notify",
  id = "wecom_smart",
  name = "WeCom Smart",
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
            key = "url",
            label_key = "notifications.fieldUrl",
            required = true,
            type = "text",
          },
          {
            key = "token",
            label_key = "notifications.fieldToken",
            secret = true,
            type = "password",
          },
        },
        id = "wecom_smart",
        name = "WeCom Smart",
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
