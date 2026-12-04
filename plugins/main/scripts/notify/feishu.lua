local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "Feishu",
  version = "1.0.0",
  channels = {
    {
      id = "feishu",
      name = "Feishu",
      fields = {
        { key = "webhook", label_key = "notifications.fieldWebhook", type = "password", secret = true, required = true },
        { key = "secret", label_key = "notifications.fieldSecret", type = "password", secret = true },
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
