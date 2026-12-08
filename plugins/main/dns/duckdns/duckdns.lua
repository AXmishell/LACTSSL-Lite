-- lactssl-plugin-files: {"i18n.json":"54f83c5f6f099a917251403e639bc66a8baf04c34502cb9dccafe8b010c6876a","plugin.json":"0280be1c4407a0644f4993d7c8f4a0d8ae1434633b25857e43211d19ba9ae0bc"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "duckdns",
  name = "DuckDNS",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "dns.provider", version = "1", methods = { "present", "cleanup" } },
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
        id = "duckdns",
        name = "DuckDNS",
      },
    },
  },
}

local function main_domain(fqdn)
  local domain = string.gsub(fqdn, "%.$", "")
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do labels[#labels + 1] = label end
  local lower = string.lower(domain)
  if string.sub(lower, -#("duckdns.org")) == "duckdns.org" and #labels >= 3 then
    return labels[#labels - 2] .. "." .. labels[#labels - 1] .. "." .. labels[#labels]
  end
  return domain
end

local function update(ctx, clear)
  local token = lactssl.cfg.string(ctx.config or {}, "token", "")
  if token == "" then return nil, "duckdns token is required" end
  local challenge = lactssl.record.get(ctx)
  local response, err = lactssl.http.request({
    method = "GET",
    url = "https://www.duckdns.org/update",
    query = {
      domains = main_domain(challenge.fqdn),
      token = token,
      clear = clear and "true" or "false",
      txt = clear and "" or challenge.value,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok or lactssl.util.trim(response.body) ~= "OK" then
    return nil, "duckdns update failed: " .. tostring(response.body)
  end
  return true
end

function plugin.present(ctx) return update(ctx, false) end
function plugin.cleanup(ctx) return update(ctx, true) end

return plugin
