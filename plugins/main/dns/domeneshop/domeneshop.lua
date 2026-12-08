-- lactssl-plugin-files: {"i18n.json":"47472c7cbdfea36e877f9598419d316e49c6c4e9d4b91a2b83c45a72cf331daf","plugin.json":"acd4cf8a7dc418b9430b7661d9e7510ef1be918aef587e3522a2e213156dce95"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "domeneshop",
  name = "Domeneshop",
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
            key = "domeneshop_api_token",
            label = "",
            label_key = "meta.field.token.label",
            required = true,
            type = "password",
          },
          {
            key = "domeneshop_api_secret",
            label = "",
            label_key = "meta.field.api_secret.label",
            required = true,
            type = "password",
          },
        },
        id = "domeneshop",
        name = "Domeneshop",
      },
    },
  },
}

local base_url = "https://api.domeneshop.no/v0"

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

local function credentials(ctx)
  local token = lactssl.cfg.string(ctx.config or {}, "domeneshop_api_token", "")
  local secret = lactssl.cfg.string(ctx.config or {}, "domeneshop_api_secret", "")
  if token == "" or secret == "" then
    return nil, nil, "domeneshop API token and secret are required"
  end
  return token, secret
end

local function request_json(ctx, method, path, payload)
  local token, secret, err = credentials(ctx)
  if err then return nil, err end
  local response, httpErr = lactssl.http.request({
    method = method,
    url = base_url .. path,
    headers = {
      ["Authorization"] = lactssl.util.basic_auth(token, secret),
      ["Accept"] = "application/json",
      ["Content-Type"] = "application/json",
    },
    json = payload,
    timeout_ms = 30000,
  })
  if httpErr then return nil, httpErr end
  local data = nil
  if (response.body or "") ~= "" then
    local decoded = lactssl.json.decode(response.body)
    if type(decoded) == "table" then data = decoded end
  end
  if not response.ok then
    return nil, "domeneshop API " .. tostring(response.status) .. ": "
      .. string.sub(response.body or "", 1, 300)
  end
  return data
end

local function find_domain(ctx, fqdn)
  local data, err = request_json(ctx, "GET", "/domains")
  if err then return nil, err end
  if type(data) ~= "table" then return nil, "domeneshop returned no domains" end
  local best = nil
  for _, domain in ipairs(data) do
    local services = domain.services or {}
    if type(services) == "table" and services.dns == true and suffix_match(fqdn, domain.domain) then
      if not best or #trim_dot(domain.domain) > #trim_dot(best.domain) then best = domain end
    end
  end
  if not best then return nil, "domeneshop domain not found for " .. fqdn end
  return best
end

local function change(ctx, clear)
  local challenge = lactssl.record.get(ctx)
  local fqdn = trim_dot(challenge.fqdn)
  local domain, err = find_domain(ctx, fqdn)
  if err then return nil, err end
  local zoneName = trim_dot(domain.domain)
  local domainID = tostring(domain.id or "")
  if domainID == "" then return nil, "domeneshop domain has no id" end
  if lower(fqdn) == lower(zoneName) then
    return nil, "domeneshop challenge FQDN must be inside a zone"
  end
  local host = string.sub(fqdn, 1, #fqdn - #zoneName - 1)
  local dnsPath = "/domains/" .. lactssl.encoding.url_path_escape(domainID) .. "/dns"

  if clear then
    local records, listErr = request_json(ctx, "GET", dnsPath)
    if listErr then return nil, listErr end
    if type(records) ~= "table" then return true end
    for _, record in ipairs(records) do
      if record.host == host and record.data == challenge.value then
        local _, deleteErr = request_json(ctx, "DELETE", dnsPath .. "/"
          .. lactssl.encoding.url_path_escape(tostring(record.id or "")))
        if deleteErr then return nil, deleteErr end
        return true
      end
    end
    return true
  end

  local _, createErr = request_json(ctx, "POST", dnsPath, {
    data = challenge.value,
    host = host,
    ttl = 300,
    type = "TXT",
  })
  if createErr then return nil, createErr end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, true) end

return plugin
