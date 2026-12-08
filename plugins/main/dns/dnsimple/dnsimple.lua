-- lactssl-plugin-files: {"i18n.json":"5efd45790dd43afef222cca807f36d11cdbeb75c6acc7bb64915f33afb4359d2","plugin.json":"a02be32db216a73b578acbb12a57cd9fd560067d0fbd56ef642b082338100cc5"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "dnsimple",
  name = "DNSimple",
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
            key = "oauth_token",
            label = "",
            label_key = "meta.field.oauth_token.label",
            required = true,
            type = "password",
          },
          {
            help_key = "meta.field.base_url.help",
            key = "base_url",
            label = "",
            label_key = "meta.field.base_url.label",
            placeholder_key = "meta.field.base_url.placeholder",
            type = "text",
          },
        },
        id = "dnsimple",
        name = "DNSimple",
      },
    },
  },
}

local default_base_url = "https://api.dnsimple.com"

local function trim_dot(value)
  return (string.gsub(lactssl.util.trim(value or ""), "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function suffix_match(fqdn, zone)
  fqdn = lower(trim_dot(fqdn))
  zone = lower(trim_dot(zone))
  return fqdn == zone or string.sub(fqdn, -#zone - 1) == "." .. zone
end

local function api_base(ctx)
  local base = lactssl.cfg.string(ctx.config or {}, "base_url", default_base_url)
  return lactssl.util.trim_right(base, "/")
end

local function token_of(ctx)
  return lactssl.cfg.string(ctx.config or {}, "oauth_token", "")
end

local function headers(token, json)
  local value = {
    ["Authorization"] = "Bearer " .. token,
    ["Accept"] = "application/json",
  }
  if json then value["Content-Type"] = "application/json" end
  return value
end

local function request_json(ctx, method, path, payload)
  local token = token_of(ctx)
  if token == "" then return nil, "dnsimple OAuth token is required" end
  local response, err = lactssl.http.request({
    method = method,
    url = api_base(ctx) .. path,
    headers = headers(token, payload ~= nil),
    json = payload,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local data = nil
  if (response.body or "") ~= "" then
    local decoded = lactssl.json.decode(response.body)
    if type(decoded) == "table" then data = decoded end
  end
  if not response.ok then
    return nil, "dnsimple API " .. tostring(response.status) .. ": "
      .. string.sub(response.body or "", 1, 300)
  end
  return data or {}
end

local function account_id(ctx)
  local data, err = request_json(ctx, "GET", "/v2/whoami")
  if err then return nil, err end
  local account = (data.data or {}).account
  if type(account) ~= "table" or account.id == nil then
    return nil, "dnsimple user tokens are not supported, use an account token"
  end
  return tostring(account.id)
end

local function find_zone(ctx, account, fqdn)
  local best = nil
  for page = 1, 20 do
    local data, err = request_json(ctx, "GET",
      "/v2/" .. account .. "/zones?per_page=100&page=" .. tostring(page))
    if err then return nil, err end
    local zones = data.data
    if type(zones) ~= "table" then break end
    for _, zone in ipairs(zones) do
      if suffix_match(fqdn, zone.name) then
        if not best or #zone.name > #best.name then best = zone end
      end
    end
    if #zones < 100 then break end
  end
  if not best then return nil, "dnsimple zone not found for " .. fqdn end
  return best
end

local function change(ctx, clear)
  local challenge = lactssl.record.get(ctx)
  local fqdn = trim_dot(challenge.fqdn)
  local account, err = account_id(ctx)
  if err then return nil, err end
  local zone, zoneErr = find_zone(ctx, account, fqdn)
  if zoneErr then return nil, zoneErr end
  local zoneName = trim_dot(zone.name)
  if lower(fqdn) == lower(zoneName) then
    return nil, "dnsimple challenge FQDN must be inside a zone"
  end
  local subdomain = string.sub(fqdn, 1, #fqdn - #zoneName - 1)
  local zonePath = "/v2/" .. account .. "/zones/" .. lactssl.encoding.url_path_escape(zoneName)
  if clear then
    local data, listErr = request_json(ctx, "GET", zonePath .. "/records?name="
      .. lactssl.encoding.url_encode(subdomain) .. "&type=TXT&per_page=100")
    if listErr then return nil, listErr end
    local records = data.data
    if type(records) ~= "table" or #records == 0 then return true end
    local lastErr = nil
    for _, record in ipairs(records) do
      local _, deleteErr = request_json(ctx, "DELETE", zonePath .. "/records/" .. tostring(record.id))
      if deleteErr and not string.find(deleteErr, "404", 1, true) then lastErr = deleteErr end
    end
    if lastErr then return nil, lastErr end
    return true
  end
  local _, createErr = request_json(ctx, "POST", zonePath .. "/records", {
    name = subdomain,
    type = "TXT",
    content = challenge.value,
    ttl = 120,
  })
  if createErr then return nil, createErr end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, true) end

return plugin
