local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "WxPusher",
  version = "1.0.0",
  channels = {
    {
      id = "wxpusher",
      name = "WxPusher",
      fields = {
        { key = "app_token", label_key = "notifications.fieldAppToken", type = "password", secret = true, required = true },
        { key = "uids", label_key = "notifications.fieldUids", type = "text" },
        { key = "topic_ids", label_key = "notifications.fieldTopicIds", type = "text" },
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local appToken = lactssl.cfg.string(cfg, "app_token", "")
  if appToken == "" then
    return nil, "wxpusher not configured"
  end
  return lactssl.notify.send_json("https://wxpusher.zjiecode.com/api/send/message", {
    appToken = appToken,
    content = lactssl.util.channel_message(ctx.title or "", ctx.body or ""),
    summary = ctx.title or "",
    contentType = 1,
    uids = lactssl.cfg.list(cfg, "uids"),
    topicIds = lactssl.cfg.list(cfg, "topic_ids"),
  }, nil)
end

return plugin
