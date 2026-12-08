-- lactssl-plugin-files: {}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "notify",
  id = "serverchan",
  name = "ServerChan",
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
            key = "sendkey",
            label_key = "notifications.fieldSendKey",
            required = true,
            secret = true,
            type = "password",
          },
          {
            default = "auto",
            key = "version",
            label_key = "notifications.fieldVersion",
            options = {
              {
                label_key = "notifications.serverchanVersionAuto",
                value = "auto",
              },
              {
                label_key = "notifications.serverchanVersionTurbo",
                value = "turbo",
              },
              {
                label_key = "notifications.serverchanVersionSC3",
                value = "sc3",
              },
            },
            type = "select",
          },
        },
        id = "serverchan",
        name = "ServerChan",
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local key = lactssl.cfg.string(cfg, "sendkey", "")
  if key == "" then
    return nil, "serverchan not configured"
  end
  local version = lactssl.cfg.string(cfg, "version", "auto")
  local escaped = lactssl.encoding.url_path_escape(key)
  local prefix = string.match(string.lower(key), "^sctp(%d+)t")
  local endpoint
  if version == "turbo" then
    endpoint = "https://sctapi.ftqq.com/" .. escaped .. ".send"
  elseif version == "sc3" then
    if not prefix then
      return nil, "invalid ServerChan SC3 send key"
    end
    endpoint = "https://" .. prefix .. ".push.ft07.com/send/" .. escaped .. ".send"
  elseif prefix then
    endpoint = "https://" .. prefix .. ".push.ft07.com/send/" .. escaped .. ".send"
  else
    endpoint = "https://sctapi.ftqq.com/" .. escaped .. ".send"
  end
  return lactssl.notify.send_form(endpoint, {
    title = ctx.title or "",
    desp = ctx.body or "",
  }, nil)
end

return plugin
