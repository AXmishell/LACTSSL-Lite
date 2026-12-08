-- lactssl-plugin-files: {}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "notify",
  id = "feishu",
  name = "Feishu",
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
          {
            key = "secret",
            label_key = "notifications.fieldSecret",
            secret = true,
            type = "password",
          },
        },
        id = "feishu",
        name = "Feishu",
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local webhook = lactssl.cfg.string(cfg, "webhook", "")
  if webhook == "" then
    return nil, "feishu not configured"
  end
  local payload = {
    msg_type = "text",
    content = { text = lactssl.util.channel_message(ctx.title or "", ctx.body or "") },
  }
  local secret = lactssl.cfg.string(cfg, "secret", "")
  if secret ~= "" then
    local timestamp = tostring(lactssl.time.now())
    payload.timestamp = timestamp
    payload.sign = lactssl.crypto.hmac_sha256_base64(timestamp .. "\n" .. secret, "")
  end
  return lactssl.notify.send_json(webhook, payload, nil)
end

return plugin
