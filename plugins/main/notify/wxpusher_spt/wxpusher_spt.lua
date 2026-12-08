-- lactssl-plugin-files: {}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "notify",
  id = "wxpusher_spt",
  name = "WxPusher SPT",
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
            key = "spt",
            label_key = "notifications.fieldSpt",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "wxpusher_spt",
        name = "WxPusher SPT",
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local spt = lactssl.cfg.string(cfg, "spt", "")
  if spt == "" then
    return nil, "wxpusher_spt not configured"
  end
  return lactssl.notify.send_json("https://wxpusher.zjiecode.com/api/send/message/simple-push", {
    spt = spt,
    content = lactssl.util.channel_message(ctx.title or "", ctx.body or ""),
    summary = ctx.title or "",
  }, nil)
end

return plugin
