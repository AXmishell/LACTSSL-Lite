local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "WeCom App",
  version = "1.0.0",
  channels = {
    {
      id = "wecom_app",
      name = "WeCom App",
      fields = {
        { key = "corp_id", label_key = "notifications.fieldCorpId", type = "text", required = true },
        { key = "corp_secret", label_key = "notifications.fieldCorpSecret", type = "password", secret = true, required = true },
        { key = "agent_id", label_key = "notifications.fieldAgentId", type = "number", default = "0" },
        { key = "to_user", label_key = "notifications.fieldToUser", type = "text", default = "@all" },
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local corpID = lactssl.cfg.string(cfg, "corp_id", "")
  local corpSecret = lactssl.cfg.string(cfg, "corp_secret", "")
  local agentID = lactssl.cfg.int(cfg, "agent_id", 0)
  if corpID == "" or corpSecret == "" or agentID == 0 then
    return nil, "wecom_app not configured"
  end
  local tokenURL = "https://qyapi.weixin.qq.com/cgi-bin/gettoken?corpid=" ..
    lactssl.encoding.url_encode(corpID) .. "&corpsecret=" .. lactssl.encoding.url_encode(corpSecret)
  local response, err = lactssl.http.request({ method = "GET", url = tokenURL })
  if err then return nil, err end
  local tokenResult = lactssl.json.decode(response.body)
  if type(tokenResult) ~= "table" or not tokenResult.access_token or tokenResult.access_token == "" then
    return nil, "wecom_app token request failed"
  end
  local endpoint = "https://qyapi.weixin.qq.com/cgi-bin/message/send?access_token=" ..
    lactssl.encoding.url_encode(tokenResult.access_token)
  return lactssl.notify.send_json(endpoint, {
    touser = lactssl.cfg.string(cfg, "to_user", "@all"),
    msgtype = "text",
    agentid = agentID,
    text = {
      content = lactssl.util.truncate_utf8(lactssl.util.channel_message(ctx.title or "", ctx.body or ""), 2000),
    },
  }, nil)
end

return plugin
