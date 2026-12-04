local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "WeCom Bot",
  version = "1.0.0",
  channels = {
    {
      id = "wecom_bot",
      name = "WeCom Bot",
      fields = {
        { key = "webhook", label_key = "notifications.fieldWebhook", type = "password", secret = true, required = true },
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
