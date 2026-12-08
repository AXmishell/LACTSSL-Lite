-- lactssl-plugin-files: {"i18n.json":"36052b1afc4770c11d5a1d363bf8a1a87340499576c7051c99b9a9af25a4b879","plugin.json":"b563c55133b64ab96da50441614426e37851695b108a6005d98bfdf00265e425"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "mittwald",
  name = "Mittwald",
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
            key = "mittwald_token",
            label = "",
            label_key = "meta.field.token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "mittwald",
        name = "Mittwald",
      },
    },
  },
}

local base_url = "https://api.mittwald.de/v2"
local ttl = 300

local function unfqdn(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(text, 300)
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "mittwald " .. action .. " returned invalid JSON"
  end
  return data
end

local function api_error(data, response)
  if type(data) == "table" then
    local message = tostring(data.message or "")
    if message ~= "" then return message end
  end
  return describe(response)
end

local function call(ctx, method, path, payload)
  local token = lactssl.cfg.string(ctx.config or {}, "mittwald_token", "")
  if token == "" then return nil, "mittwald token is required" end

  local options = {
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. token,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then
    options.headers["Content-Type"] = "application/json"
    options.json = payload
  end
  return lactssl.http.request(options)
end

local function candidates(fqdn)
  local labels = {}
  for label in string.gmatch(lower(unfqdn(fqdn)), "[^.]+") do labels[#labels + 1] = label end
  local names = {}
  for index = 1, #labels do
    names[#names + 1] = table.concat(labels, ".", index, #labels)
  end
  return names
end

local function subdomain(fqdn, zone)
  local name = lower(unfqdn(fqdn))
  local target = lower(unfqdn(zone))
  if name == target then return "" end
  local suffix = "." .. target
  if string.sub(name, -#suffix) ~= suffix then return nil end
  return string.sub(name, 1, #name - #suffix)
end

local function list_matching(items, key, fqdn)
  for _, candidate in ipairs(candidates(fqdn)) do
    for _, item in ipairs(items) do
      if lower(item[key] or "") == candidate then return item end
    end
  end
  return nil
end

local function list_domains(ctx)
  local response, err = call(ctx, "GET", "/domains", nil)
  if err then return nil, err end
  local data, decodeErr = decode(response, "list domains")
  if decodeErr then return nil, decodeErr end
  if not response.ok then
    return nil, "mittwald list domains failed: " .. api_error(data, response)
  end
  if type(data) ~= "table" then return {} end
  return data
end

local function list_zones(ctx, projectID)
  local response, err = call(ctx, "GET", "/projects/" .. lactssl.encoding.url_path_escape(tostring(projectID)) .. "/dns-zones", nil)
  if err then return nil, err end
  local data, decodeErr = decode(response, "list DNS zones")
  if decodeErr then return nil, decodeErr end
  if not response.ok then
    return nil, "mittwald list DNS zones failed: " .. api_error(data, response)
  end
  if type(data) ~= "table" then return {} end
  return data
end

local function exact_zone(zones, fqdn)
  local name = lower(unfqdn(fqdn))
  for _, zone in ipairs(zones) do
    if lower(unfqdn(zone.domain)) == name then return zone end
  end
  return nil
end

local function update_txt(ctx, zoneID, entries)
  local response, err = call(ctx, "PUT", "/dns-zones/"
    .. lactssl.encoding.url_path_escape(tostring(zoneID)) .. "/record-sets/txt", {
      settings = { ttl = { seconds = ttl } },
      entries = entries,
    })
  if err then return nil, err end
  local data, decodeErr = decode(response, "update TXT record")
  if decodeErr then return nil, decodeErr end
  if not response.ok then
    return nil, "mittwald update TXT record failed: " .. api_error(data, response)
  end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)

  local domains, err = list_domains(ctx)
  if not domains then return nil, err end
  local domain = list_matching(domains, "domain", fqdn)
  if not domain then
    return nil, "mittwald domain not found for " .. fqdn
  end

  local zones, zoneErr = list_zones(ctx, domain.projectId)
  if not zones then return nil, zoneErr end

  local zone = exact_zone(zones, fqdn)
  if not zone then
    local parent = list_matching(zones, "domain", fqdn)
    if not parent then
      return nil, "mittwald zone not found for " .. fqdn
    end

    local name, subErr = subdomain(fqdn, parent.domain)
    if not name or name == "" then
      return nil, subErr or "mittwald could not extract subdomain from " .. fqdn
    end

    local response, createErr = call(ctx, "POST", "/dns-zones", {
      name = name,
      parentZoneId = parent.id,
    })
    if createErr then return nil, createErr end
    local data, decodeErr = decode(response, "create DNS zone")
    if decodeErr then return nil, decodeErr end
    if not response.ok then
      return nil, "mittwald create DNS zone failed: " .. api_error(data, response)
    end
    zone = data
  end

  if not zone or not zone.id then
    return nil, "mittwald could not resolve a DNS zone for " .. fqdn
  end

  return update_txt(ctx, zone.id, { challenge.value })
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)

  local domains, err = list_domains(ctx)
  if not domains then return nil, err end
  local domain = list_matching(domains, "domain", fqdn)
  if not domain then return true end

  local zones, zoneErr = list_zones(ctx, domain.projectId)
  if not zones then return nil, zoneErr end

  local zone = exact_zone(zones, fqdn)
  if not zone or not zone.id then return true end

  return update_txt(ctx, zone.id, {})
end

return plugin
