local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "ChronoCat",
  version = "1.0.0",
  channels = {
    {
      id = "chronocat",
      name = "ChronoCat",
      fields = {
        { key = "url", label_key = "notifications.fieldServerUrl", type = "text", default = "http://127.0.0.1:5500" },
        { key = "token", label_key = "notifications.fieldToken", type = "password", secret = true },
        {
          key = "target_type",
          label_key = "notifications.fieldTargetType",
          type = "select",
          default = "private",
          options = {
            { value = "private", label_key = "notifications.optionPrivate" },
            { value = "group", label_key = "notifications.optionGroup" },
          },
        },
        { key = "target", label_key = "notifications.fieldTarget", type = "text", required = true },
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local target = lactssl.cfg.string(cfg, "target", "")
  if target == "" then
    return nil, "chronocat not configured"
  end
  local endpoint = lactssl.util.trim_right(lactssl.cfg.string(cfg, "url", "http://127.0.0.1:5500"), "/") .. "/api/message/send"
  local payload = {
    target = target,
    target_type = lactssl.cfg.string(cfg, "target_type", "private"),
    message = lactssl.util.channel_message(ctx.title or "", ctx.body or ""),
  }
  return lactssl.notify.send_json(endpoint, payload, lactssl.notify.bearer(lactssl.cfg.string(cfg, "token", "")))
end

return plugin
