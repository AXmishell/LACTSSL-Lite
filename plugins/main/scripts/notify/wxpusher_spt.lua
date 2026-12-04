local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "WxPusher SPT",
  version = "1.0.0",
  channels = {
    {
      id = "wxpusher_spt",
      name = "WxPusher SPT",
      fields = {
        { key = "spt", label_key = "notifications.fieldSpt", type = "password", secret = true, required = true },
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
