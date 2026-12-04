local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "Synology Chat",
  version = "1.0.0",
  channels = {
    {
      id = "synology_chat",
      name = "Synology Chat",
      fields = {
        { key = "url", label_key = "notifications.fieldWebhook", type = "password", secret = true, required = true },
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
