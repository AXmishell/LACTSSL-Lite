local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "DingTalk",
  version = "1.0.0",
  channels = {
    {
      id = "dingtalk",
      name = "DingTalk",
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
    return nil, "dingtalk not configured"
  end
  local secret = lactssl.cfg.string(cfg, "secret", "")
  if secret ~= "" then
    local timestamp = tostring(lactssl.time.now_milli())
    local sign = lactssl.crypto.hmac_sha256_base64(secret, timestamp .. "\n" .. secret)
    webhook = lactssl.url.add_query(webhook, { timestamp = timestamp, sign = sign })
  end
  local title = lactssl.util.escape_markdown(ctx.title or "")
  local payload = {
    msgtype = "markdown",
    markdown = {
      title = title,
      text = "### " .. title .. "\n\n" .. lactssl.util.escape_markdown(ctx.body or ""),
    },
  }
  return lactssl.notify.send_json(webhook, payload, nil)
end

return plugin
