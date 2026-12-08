-- lactssl-plugin-files: {}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "notify",
  id = "synology_chat",
  name = "Synology Chat",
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
            label_key = "notifications.fieldWebhook",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "synology_chat",
        name = "Synology Chat",
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local endpoint = lactssl.cfg.string(cfg, "url", "")
  if endpoint == "" then
    return nil, "synology_chat not configured"
  end
  local payload = lactssl.json.encode({
    text = lactssl.util.channel_message(ctx.title or "", ctx.body or ""),
  })
  return lactssl.notify.send_form(endpoint, { payload = payload }, nil)
end

return plugin
