-- lactssl-plugin-files: {}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "notify",
  id = "custom",
  name = "Custom Webhook",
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
            label_key = "notifications.fieldUrl",
            required = true,
            type = "text",
          },
          {
            default = "POST",
            key = "method",
            label_key = "notifications.fieldMethod",
            options = {
              {
                label_key = "notifications.optionPost",
                value = "POST",
              },
              {
                label_key = "notifications.optionGet",
                value = "GET",
              },
            },
            type = "select",
          },
          {
            key = "headers",
            label_key = "notifications.fieldHeaders",
            placeholder = "{\"Content-Type\":\"application/json\"}",
            secret = true,
            type = "textarea",
          },
          {
            key = "body",
            label_key = "notifications.fieldBody",
            placeholder = "{\"title\":\"{title}\",\"content\":\"{content}\"}",
            secret = true,
            type = "textarea",
          },
        },
        id = "custom",
        name = "Custom Webhook",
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
