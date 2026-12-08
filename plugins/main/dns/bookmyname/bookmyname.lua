-- lactssl-plugin-files: {"i18n.json":"fbd4687da1fa62501fd7338fb3052ec82d475e87585aaab3c3cffef789866cf6","plugin.json":"16a3ae8eb0f8aa68c6b0e0a33737c90fa2c84720f5d55939593b60106bb60b5c"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "bookmyname",
  name = "BookMyName",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "dns.provider", version = "1", methods = { "present", "cleanup" } },
    { name = "dns.records", version = "1", methods = { "present", "cleanup" } },
  },
  permissions = { "dns:write", "network:http", "network:https", "network:private" },
  metadata = {
    providers = {
      {
        fields = {
          {
            key = "bookmyname_username",
            label = "",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "bookmyname_password",
            label = "",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "bookmyname",
        name = "BookMyName",
      },
    },
  },
}

local BASE = "https://www.bookmyname.com/dyndns/"
local TTL = 120

local function strip_dot(value)
  value = lactssl.util.trim(value or "")
  if value == "" then return "" end
  return (string.gsub(value, "%.$", ""))
end

local function update(ctx, action, success)
  local cfg = ctx.config or {}
  local username = lactssl.cfg.string(cfg, "bookmyname_username", "")
  local password = lactssl.cfg.string(cfg, "bookmyname_password", "")
  if username == "" or password == "" then
    return nil, "bookmyname username and password are required"
  end
  local challenge = lactssl.record.get(ctx)
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE,
    query = {
      ["do"] = action,
      hostname = strip_dot(challenge.fqdn),
      type = "txt",
      ttl = tostring(TTL),
      value = challenge.value,
    },
    headers = {
      ["Authorization"] = lactssl.util.basic_auth(username, password),
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local body = lactssl.util.trim((response and response.body) or "")
  if not response.ok then
    return nil, "bookmyname " .. action .. " failed: HTTP " .. tostring(response.status) .. " " .. tostring(body)
  end
  if string.sub(body, 1, #success) ~= success then
    return nil, "bookmyname " .. action .. " failed: " .. tostring(body)
  end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  return update(ctx, "add", "good: update done")
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  return update(ctx, "remove", "good: remove done")
end

return plugin
