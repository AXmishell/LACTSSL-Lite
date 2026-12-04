local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "PushPlus",
  version = "1.0.0",
  channels = {
    {
      id = "pushplus",
      name = "PushPlus",
      fields = {
        { key = "token", label_key = "notifications.fieldToken", type = "password", secret = true, required = true },
        { key = "topic", label_key = "notifications.fieldTopic", type = "text" },
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local token = lactssl.cfg.string(cfg, "token", "")
  if token == "" then
    return nil, "pushplus not configured"
  end
  local payload = {
    token = token,
    title = ctx.title or "",
    content = lactssl.util.escape_markdown(ctx.body or ""),
    template = "markdown",
  }
  local topic = lactssl.cfg.string(cfg, "topic", "")
  if topic ~= "" then payload.topic = topic end
  return lactssl.notify.send_json("https://www.pushplus.plus/send", payload, nil)
end

return plugin
