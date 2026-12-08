-- lactssl-plugin-files: {}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "notify",
  id = "chronocat",
  name = "ChronoCat",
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
            default = "http://127.0.0.1:5500",
            key = "url",
            label_key = "notifications.fieldServerUrl",
            type = "text",
          },
          {
            key = "token",
            label_key = "notifications.fieldToken",
            secret = true,
            type = "password",
          },
          {
            default = "private",
            key = "target_type",
            label_key = "notifications.fieldTargetType",
            options = {
              {
                label_key = "notifications.optionPrivate",
                value = "private",
              },
              {
                label_key = "notifications.optionGroup",
                value = "group",
              },
            },
            type = "select",
          },
          {
            key = "target",
            label_key = "notifications.fieldTarget",
            required = true,
            type = "text",
          },
        },
        id = "chronocat",
        name = "ChronoCat",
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
