-- lactssl-plugin-files: {"i18n.json":"231dddf6ac445cc185d960ac7ba2a9b836dcc949929f61712f30571d8990f911","plugin.json":"30def0290763f8f84bbb47ed0fb9f50ab35a2a30a59cf8a14d303e83c057b8e2"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "autodns",
  name = "AutoDNS",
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
            key = "autodns_endpoint",
            label = "Endpoint",
            type = "text",
          },
          {
            key = "autodns_context",
            label = "Context",
            type = "text",
          },
          {
            key = "autodns_api_user",
            label = "API User",
            type = "text",
          },
          {
            key = "autodns_api_password",
            label = "API Password",
            secret = true,
            type = "password",
          },
        },
        id = "autodns",
        name = "AutoDNS",
      },
    },
  },
}

local default_endpoint = "https://api.autodns.com/v1"
local default_context = 4
local default_ttl = 600

local function client(ctx)
  local cfg = ctx.config or {}
  local user = lactssl.cfg.string(cfg, "autodns_api_user", "")
  local password = lactssl.cfg.string(cfg, "autodns_api_password", "")
  if user == "" or password == "" then
    return nil, "autodns: autodns_api_user and autodns_api_password are required"
  end
  local endpoint = lactssl.cfg.string(cfg, "autodns_endpoint", "")
  if endpoint == "" then endpoint = default_endpoint end
  local context = lactssl.cfg.int(cfg, "autodns_context", default_context)
  if context <= 0 then context = default_context end
  return {
    endpoint = string.gsub(endpoint, "/+$", ""),
    user = user,
    password = password,
    context = context,
  }
end

local function post_stream(ctx, fqdn, parameters)
  local auth, err = client(ctx)
  if not auth then return nil, err end
  return lactssl.http.request({
    method = "POST",
    url = auth.endpoint .. "/zone/" .. fqdn .. "/_stream",
    headers = {
      ["Accept"] = "application/json",
      ["X-Domainrobot-Context"] = tostring(auth.context),
      ["Authorization"] = lactssl.util.basic_auth(auth.user, auth.password),
    },
    json = parameters,
    timeout_ms = 30000,
  })
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = challenge.fqdn
  local record = { name = fqdn, ttl = default_ttl, type = "TXT", value = challenge.value }

  local res, err = post_stream(ctx, fqdn, { adds = { record } })
  if err then return nil, err end
  if not res.ok then return nil, "autodns: add record failed: " .. tostring(res.body) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = challenge.fqdn
  local record = { name = fqdn, ttl = default_ttl, type = "TXT", value = challenge.value }

  local res, err = post_stream(ctx, fqdn, { rems = { record } })
  if err then return nil, err end
  if not res.ok then return nil, "autodns: remove record failed: " .. tostring(res.body) end
  return true
end

return plugin
