-- lactssl-plugin-files: {}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "notify",
  id = "bark",
  name = "Bark",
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
            key = "url",
            label_key = "notifications.fieldServerUrl",
            type = "text",
          },
          {
            key = "key",
            label_key = "notifications.fieldKey",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "sound",
            label_key = "notifications.fieldSound",
            type = "text",
          },
          {
            key = "group",
            label_key = "notifications.fieldGroup",
            type = "text",
          },
        },
        id = "bark",
        name = "Bark",
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local key = lactssl.cfg.string(cfg, "key", "")
  if key == "" then
    return nil, "bark not configured"
  end
  local base = lactssl.cfg.string(cfg, "url", "https://api.day.app")
  local payload = { title = ctx.title or "", body = ctx.body or "" }
  local sound = lactssl.cfg.string(cfg, "sound", "")
  if sound ~= "" then payload.sound = sound end
  local group = lactssl.cfg.string(cfg, "group", "")
  if group ~= "" then payload.group = group end
  local endpoint = lactssl.util.trim_right(base, "/") .. "/" .. lactssl.encoding.url_path_escape(key)
  return lactssl.notify.send_json(endpoint, payload, nil)
end

return plugin
