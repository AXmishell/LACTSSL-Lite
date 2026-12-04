local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "go-cqhttp",
  version = "1.0.0",
  channels = {
    {
      id = "gocqhttp",
      name = "go-cqhttp",
      fields = {
        { key = "url", label_key = "notifications.fieldServerUrl", type = "text", default = "http://127.0.0.1:5700" },
        { key = "access_token", label_key = "notifications.fieldAccessToken", type = "password", secret = true },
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
        { key = "target_id", label_key = "notifications.fieldTargetId", type = "text", required = true },
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local target = lactssl.cfg.string(cfg, "target_id", "")
  if target == "" then
    return nil, "gocqhttp not configured"
  end
  local base = lactssl.util.trim_right(lactssl.cfg.string(cfg, "url", "http://127.0.0.1:5700"), "/")
  local endpoint = base .. "/send_private_msg"
  local key = "user_id"
  if lactssl.cfg.string(cfg, "target_type", "private") == "group" then
    endpoint = base .. "/send_group_msg"
    key = "group_id"
  end
  local payload = {
    message = lactssl.util.channel_message(ctx.title or "", ctx.body or ""),
  }
  payload[key] = target
  return lactssl.notify.send_json(endpoint, payload, lactssl.notify.bearer(lactssl.cfg.string(cfg, "access_token", "")))
end

return plugin
