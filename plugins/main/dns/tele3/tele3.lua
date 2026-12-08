-- lactssl-plugin-files: {"i18n.json":"40ef836b990ba62bdf79dfd489a8d5e7e123641ed26dfc52b214e524dacd972d","plugin.json":"4828c1cbc68a3d0f0e966d9e60f038a98f01543574d038d22a3648cdb903e217"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "tele3",
  name = "Tele3",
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
            key = "tele3_key",
            label = "Key",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "tele3_secret",
            label = "Secret",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "tele3",
        name = "Tele3",
      },
    },
  },
}

local BASE_URL = "https://www.tele3.cz/acme/"

local function trim(value) return lactssl.util.trim(tostring(value or "")) end

local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end

local function apply(ctx, operation)
  local cfg = ctx.config or {}
  local key = lactssl.cfg.string(cfg, "tele3_key", "")
  local secret = lactssl.cfg.string(cfg, "tele3_secret", "")
  if key == "" or secret == "" then
    return nil, "tele3 key and secret are required"
  end

  local challenge = lactssl.record.get(ctx)
  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE_URL,
    json = {
      key = key,
      secret = secret,
      ope = operation,
      domain = strip_dot(challenge.fqdn),
      value = challenge.value,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end

  local body = trim((response and response.body) or "")
  if not response.ok then
    return nil, "tele3 " .. operation .. " failed: HTTP " .. tostring(response.status) .. " "
      .. lactssl.util.truncate_utf8(body, 300)
  end
  if body ~= "success" then
    return nil, "tele3 " .. operation .. " failed: " .. lactssl.util.truncate_utf8(body, 300)
  end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return apply(ctx, "add") end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return apply(ctx, "rm") end

return plugin
