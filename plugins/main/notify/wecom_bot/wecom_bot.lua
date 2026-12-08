-- lactssl-plugin-files: {}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "notify",
  id = "wecom_bot",
  name = "WeCom Bot",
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
            key = "webhook",
            label_key = "notifications.fieldWebhook",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "wecom_bot",
        name = "WeCom Bot",
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local webhook = lactssl.cfg.string(cfg, "webhook", "")
  if webhook == "" then
    return nil, "wecom_bot not configured"
  end
  local content = lactssl.util.escape_markdown((ctx.title or "") .. "\n" .. (ctx.body or ""))
  return lactssl.notify.send_json(webhook, {
    msgtype = "markdown",
    markdown = { content = lactssl.util.truncate_utf8(content, 4000) },
  }, nil)
end

return plugin
