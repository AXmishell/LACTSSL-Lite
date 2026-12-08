-- lactssl-plugin-files: {"i18n.json":"ebe7f7af0f9a8970f97b4426b2185871dc75125e54b412f13879adc9cfd5737d","plugin.json":"db6fc4d3b1e5bc0c838107e1240b618fc698c962a3648e3d77fbb8cd2790935c"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "zoneedit",
  name = "ZoneEdit",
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
            key = "zoneedit_user",
            label = "Username",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "zoneedit_auth_token",
            label = "Auth Token",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "zoneedit",
        name = "ZoneEdit",
      },
    },
  },
}

local BASE_URL = "https://dynamic.zoneedit.com"

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function describe(response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return body
end

local function credentials(ctx)
  local cfg = (ctx and ctx.config) or {}
  local user = trim(lactssl.cfg.string(cfg, "zoneedit_user", ""))
  local token = trim(lactssl.cfg.string(cfg, "zoneedit_auth_token", ""))
  if user == "" or token == "" then
    return nil, "zoneedit: zoneedit_user and zoneedit_auth_token are required"
  end
  return user, token
end

local function perform(ctx, action, host, rdata)
  local user, token = credentials(ctx)
  if not user then return nil, token end

  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE_URL .. "/" .. action,
    query = { host = host, rdata = rdata },
    headers = {
      ["Authorization"] = lactssl.util.basic_auth(user, token),
      ["Accept"] = "text/xml, text/plain",
    },
    timeout_ms = 30000,
  })
  return response, err
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)

  local response, err = perform(ctx, "txt-create.php", fqdn, challenge.value)
  if err then return nil, err end
  if not response.ok then
    return nil, "zoneedit: create TXT record failed: " .. describe(response)
  end
  if not lactssl.util.contains(response.body or "", "SUCCESS") then
    return nil, "zoneedit: create TXT record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)

  local response, err = perform(ctx, "txt-delete.php", fqdn, challenge.value)
  if err then return nil, err end
  if response.ok and lactssl.util.contains(response.body or "", "SUCCESS") then return true end

  -- 记录已不存在时按成功处理，保持清理幂等。
  local body = string.lower(response.body or "")
  if string.find(body, "not found", 1, true) or string.find(body, "does not exist", 1, true)
    or string.find(body, "no such", 1, true) then
    return true
  end

  return nil, "zoneedit: delete TXT record failed: " .. describe(response)
end

return plugin
