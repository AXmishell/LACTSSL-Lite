-- lactssl-plugin-files: {"i18n.json":"22cc5058f72968750f449d7b8ccdf90d8cd10250bf32cdfd41e124e1b3d0093e","plugin.json":"0645d4223c4e3886e32125215284a10646c84039b54c382f7c6e3e0f3b2ec369"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "dnsservices",
  name = "DNS.services",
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
            key = "dnsservices_username",
            label = "Username",
            required = true,
            type = "text",
          },
          {
            key = "dnsservices_password",
            label = "Password",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "dnsservices",
        name = "DNS.services",
      },
    },
  },
}

local base_url = "https://dns.services/api"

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
  local username = lactssl.cfg.string(ctx.config or {}, "dnsservices_username", "")
  local password = lactssl.cfg.string(ctx.config or {}, "dnsservices_password", "")
  if username == "" or password == "" then
    return nil, nil, "dnsservices username and password are required"
  end
  return username, password
end

local function request_json(ctx, method, path, payload)
  local username, password, err = credentials(ctx)
  if err then return nil, err end
  local response, httpErr = lactssl.http.request({
    method = method,
    url = base_url .. path,
    headers = {
      ["Authorization"] = lactssl.util.basic_auth(username, password),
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
    return nil, "dnsservices API " .. tostring(response.status) .. ": "
      .. string.sub(response.body or "", 1, 300)
  end
  return data or {}
end

local function find_zone(ctx, fqdn)
  local data, err = request_json(ctx, "GET", "/dns")
  if err then return nil, err end
  local zones = data.zones
  if type(zones) ~= "table" then return nil, "dnsservices returned no zones" end
  local best = nil
  for _, zone in ipairs(zones) do
    if suffix_match(fqdn, zone.name) then
      if not best or #trim_dot(zone.name) > #trim_dot(best.name) then best = zone end
    end
  end
  if not best then return nil, "dnsservices zone not found for " .. fqdn end
  return best
end

local function change(ctx, clear)
  local challenge = lactssl.record.get(ctx)
  local fqdn = trim_dot(challenge.fqdn)
  local zone, err = find_zone(ctx, fqdn)
  if err then return nil, err end
  local zoneName = trim_dot(zone.name)
  local serviceID = tostring(zone.service_id or zone.serviceID or "")
  local domainID = tostring(zone.domain_id or zone.domainID or "")
  if serviceID == "" or domainID == "" then return nil, "dnsservices zone has no IDs" end
  if lower(fqdn) == lower(zoneName) then
    return nil, "dnsservices challenge FQDN must be inside a zone"
  end
  local subdomain = string.sub(fqdn, 1, #fqdn - #zoneName - 1)
  local recordsPath = "/service/" .. lactssl.encoding.url_path_escape(serviceID)
    .. "/dns/" .. lactssl.encoding.url_path_escape(domainID)

  if clear then
    local data, listErr = request_json(ctx, "GET", recordsPath)
    if listErr then return nil, listErr end
    local records = data.records
    if type(records) ~= "table" then return true end
    for _, record in ipairs(records) do
      if record.type == "TXT" and record.content == challenge.value then
        local _, deleteErr = request_json(ctx, "DELETE", recordsPath .. "/records/"
          .. lactssl.encoding.url_path_escape(tostring(record.id or "")))
        if deleteErr then return nil, deleteErr end
        return true
      end
    end
    return true
  end

  local _, createErr = request_json(ctx, "POST", recordsPath .. "/records", {
    name = subdomain,
    ttl = 120,
    type = "TXT",
    content = challenge.value,
  })
  if createErr then return nil, createErr end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, true) end

return plugin
