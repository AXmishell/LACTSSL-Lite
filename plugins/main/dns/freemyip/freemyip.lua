-- lactssl-plugin-files: {"i18n.json":"3f40f9cdef75143c9c005f0a217bc57e6165fb262a87e18019633fecad50a9e3","plugin.json":"62daf7631747a03492926eebb333b7aca01f67859a8c9a2f6dd3c5a3c862032f"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "freemyip",
  name = "FreeMyIP",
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
            key = "token",
            label = "",
            label_key = "meta.field.token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "freemyip",
        name = "FreeMyIP",
      },
    },
  },
}

local function subdomain(fqdn)
  local domain = string.gsub(fqdn, "%.$", "")
  local suffix = ".freemyip.com"
  if string.lower(domain):sub(-#suffix) ~= suffix then
    return nil, "free.myip domain must end with freemyip.com"
  end
  return string.sub(domain, 1, #domain - #suffix)
end

local function update(ctx, clear)
  local token = lactssl.cfg.string(ctx.config or {}, "token", "")
  if token == "" then return nil, "freemyip token is required" end
  local challenge = lactssl.record.get(ctx)
  local sub, err = subdomain(challenge.fqdn)
  if err then return nil, err end
  local response, httpErr = lactssl.http.request({
    method = "GET",
    url = "https://freemyip.com/update",
    query = {
      token = token,
      domain = sub .. ".freemyip.com",
      txt = clear and "null" or challenge.value,
      verbose = "yes",
    },
    timeout_ms = 30000,
  })
  if httpErr then return nil, httpErr end
  local body = lactssl.util.trim(response.body)
  if not response.ok or string.sub(body, 1, 2) ~= "OK" then
    return nil, "freemyip update failed: " .. tostring(body)
  end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return update(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return update(ctx, true) end

return plugin
