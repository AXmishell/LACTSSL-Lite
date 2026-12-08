-- lactssl-plugin-files: {"i18n.json":"9a57836e01c76971af024cdd4b2eb2afcf0ed4746e55c1f084e2814d4ee886e3","plugin.json":"1931bddd014b74c61f5a668cbc8684484902b32c78f410cc528e9f3139d76c6e"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "rackspace",
  name = "Rackspace",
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
            key = "rackspace_user",
            label = "",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "rackspace_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "rackspace",
        name = "Rackspace",
      },
    },
  },
}

local IDENTITY_URL = "https://identity.api.rackspacecloud.com/v2.0/tokens"
local TTL = 300
local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://dns.google/resolve",
  "https://cloudflare-dns.com/dns-query",
}

local function trim(value) return lactssl.util.trim(tostring(value or "")) end
local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end
local function lower(value) return string.lower(tostring(value or "")) end
local function segment(value) return lactssl.encoding.url_path_escape(tostring(value)) end

local function fail(prefix, response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  return nil, prefix .. ": HTTP " .. tostring(response and response.status or 0) .. " " .. body
end

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(strip_dot(domain), "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function soa_name(data)
  for _, key in ipairs({ "Answer", "Authority" }) do
    local records = data[key]
    if type(records) == "table" then
      for _, record in ipairs(records) do
        if tonumber(record.type) == 6 and type(record.name) == "string" then
          return strip_dot(record.name)
        end
      end
    end
  end
  return nil
end

local function lookup_soa(name)
  for _, endpoint in ipairs(DOH_URLS) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = endpoint,
      query = { name = strip_dot(name) .. ".", type = "SOA" },
      headers = { ["Accept"] = "application/dns-json" },
      timeout_ms = 8000,
    })
    if not err and response.ok then
      local data = lactssl.json.decode(response.body)
      if type(data) == "table" then
        local owner = soa_name(data)
        if owner then return owner end
      end
    end
  end
  return nil
end

local function zone_is_suffix(zone, fqdn)
  return zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone)
end

local function find_zone(fqdn)
  local owner = lookup_soa(fqdn)
  if owner and zone_is_suffix(owner, fqdn) then return owner end
  local labels = labels_of(fqdn)
  for index = 2, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    owner = lookup_soa(candidate)
    if owner and zone_is_suffix(owner, candidate) then return owner end
  end
  return nil, "could not determine zone for " .. strip_dot(fqdn)
end

local function decode(response)
  local body = trim(response and response.body or "")
  if body == "" then return nil end
  local data = lactssl.json.decode(body)
  if type(data) ~= "table" then return nil end
  return data
end

local function login(config)
  local user = lactssl.cfg.string(config, "rackspace_user", "")
  local apiKey = lactssl.cfg.string(config, "rackspace_api_key", "")
  if user == "" or apiKey == "" then
    return nil, "rackspace user and api key are required"
  end

  local response, err = lactssl.http.request({
    method = "POST",
    url = IDENTITY_URL,
    headers = { ["Accept"] = "application/json" },
    json = {
      auth = {
        ["RAX-KSKEY:apiKeyCredentials"] = { username = user, apiKey = apiKey },
      },
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("rackspace login failed", response) end
  local data = decode(response)
  if not data or type(data.access) ~= "table" then return nil, "rackspace login response is invalid" end

  local token = data.access.token and data.access.token.id or ""
  if trim(token) == "" then return nil, "rackspace login did not return a token" end

  local endpoint = nil
  for _, service in ipairs(data.access.serviceCatalog or {}) do
    if service.name == "cloudDNS" and type(service.endpoints) == "table" then
      for _, item in ipairs(service.endpoints) do
        if item.publicURL and trim(item.publicURL) ~= "" then
          endpoint = string.gsub(trim(item.publicURL), "/+$", "")
          break
        end
      end
    end
    if endpoint then break end
  end
  if not endpoint then return nil, "rackspace did not return a cloudDNS endpoint" end
  return { base = endpoint, token = trim(token) }
end

local function headers(client)
  return { ["Accept"] = "application/json", ["X-Auth-Token"] = client.token }
end

local function hosted_zone_id(client, zone)
  local response, err = lactssl.http.request({
    method = "GET",
    url = client.base .. "/domains",
    query = { name = strip_dot(zone) },
    headers = headers(client),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("rackspace list domains failed", response) end
  local data = decode(response)
  if not data then return nil, "rackspace domains response is invalid" end
  local total = tonumber(data.totalEntries or 0) or 0
  if total ~= 1 then
    return nil, "rackspace found " .. tostring(total) .. " zones for " .. strip_dot(zone)
  end
  local domain = (data.domains or {})[1]
  if not domain or domain.id == nil then return nil, "rackspace zone id is missing" end
  return tostring(domain.id)
end

local function unquote(value)
  local text = tostring(value or "")
  text = string.gsub(text, '^"', "")
  text = string.gsub(text, '"$', "")
  return text
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local client, loginErr = login(ctx.config or {})
  if not client then return nil, loginErr end

  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then return nil, zoneErr end
  local zoneID, idErr = hosted_zone_id(client, zone)
  if not zoneID then return nil, idErr end

  local response, err = lactssl.http.request({
    method = "POST",
    url = client.base .. "/domains/" .. segment(zoneID) .. "/records",
    headers = headers(client),
    json = {
      records = {
        {
          name = strip_dot(challenge.fqdn),
          type = "TXT",
          data = challenge.value,
          ttl = TTL,
        },
      },
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("rackspace add record failed", response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local client, loginErr = login(ctx.config or {})
  if not client then return nil, loginErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then return nil, zoneErr end
  local zoneID, idErr = hosted_zone_id(client, zone)
  if not zoneID then return nil, idErr end

  local response, err = lactssl.http.request({
    method = "GET",
    url = client.base .. "/domains/" .. segment(zoneID) .. "/records",
    query = { type = "TXT", name = fqdn },
    headers = headers(client),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then return fail("rackspace search records failed", response) end

  local data = decode(response)
  if not data then return nil, "rackspace records response is invalid" end
  for _, record in ipairs(data.records or {}) do
    local name = lower(strip_dot(record.name or ""))
    local value = tostring(record.data or "")
    if lower(record.type or "") == "txt"
      and name == lower(fqdn)
      and (value == challenge.value or unquote(value) == challenge.value)
      and record.id ~= nil then
      local deleted, deleteErr = lactssl.http.request({
        method = "DELETE",
        url = client.base .. "/domains/" .. segment(zoneID) .. "/records",
        query = { id = tostring(record.id) },
        headers = headers(client),
        timeout_ms = 30000,
      })
      if deleteErr then return nil, deleteErr end
      if deleted.status ~= 404 and not deleted.ok then
        return fail("rackspace delete record failed", deleted)
      end
    end
  end
  return true
end

return plugin
