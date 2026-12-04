local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "Custom Webhook",
  version = "1.0.0",
  channels = {
    {
      id = "custom",
      name = "Custom Webhook",
      fields = {
        { key = "url", label_key = "notifications.fieldUrl", type = "text", required = true },
        {
          key = "method",
          label_key = "notifications.fieldMethod",
          type = "select",
          default = "POST",
          options = {
            { value = "POST", label_key = "notifications.optionPost" },
            { value = "GET", label_key = "notifications.optionGet" },
          },
        },
        { key = "headers", label_key = "notifications.fieldHeaders", type = "textarea", secret = true, placeholder = '{"Content-Type":"application/json"}' },
        { key = "body", label_key = "notifications.fieldBody", type = "textarea", secret = true, placeholder = '{"title":"{title}","content":"{content}"}' },
      },
    },
  },
}

function plugin.send(ctx)
  local cfg = ctx.config or {}
  local endpoint = lactssl.cfg.string(cfg, "url", "")
  if endpoint == "" then
    return nil, "custom webhook not configured"
  end
  local method = string.upper(lactssl.cfg.string(cfg, "method", "POST"))
  local headers = {}
  local rawHeaders = lactssl.cfg.string(cfg, "headers", "")
  if rawHeaders ~= "" then
    local decoded, err = lactssl.json.decode(rawHeaders)
    if err then
      return nil, "invalid headers JSON: " .. tostring(err)
    end
    if type(decoded) == "table" then headers = decoded end
  end
  local contentType = headers["Content-Type"] or headers["content-type"] or "application/json"
  local template = lactssl.cfg.string(cfg, "body", '{"title":"{title}","content":"{content}"}')
  local title = ctx.title or ""
  local body = ctx.body or ""
  if string.find(string.lower(contentType), "json", 1, true) then
    title = lactssl.util.escape_json_string(title)
    body = lactssl.util.escape_json_string(body)
  end
  local rendered = lactssl.util.replace(
    lactssl.util.replace(template, "{title}", title),
    "{content}", body
  )
  return lactssl.notify.send_text(endpoint, rendered, contentType, method, headers)
end

return plugin
