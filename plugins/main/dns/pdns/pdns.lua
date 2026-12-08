-- lactssl-plugin-files: {"i18n.json":"c250dfea89c71a39f3fe747daed06d2be735b4505e89c63b65e0f7daacdd7b52","plugin.json":"49012e2dd3c35016a27f3b04755846ba6c1d8bdcb8858978f8072a720acd49f9"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "pdns",
  name = "PowerDNS",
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
            help_key = "meta.field.api_url.help",
            key = "api_url",
            label = "",
            label_key = "meta.field.api_url.label",
            placeholder_key = "meta.field.api_url.placeholder",
            required = true,
            type = "text",
          },
          {
            key = "api_key",
            label = "",
            label_key = "meta.field.api_key.label.pdns",
            required = true,
            secret = true,
            type = "password",
          },
          {
            default = "localhost",
            help_key = "meta.field.server_name.help",
            key = "server_name",
            label = "",
            label_key = "meta.field.server_name.label",
            type = "text",
          },
          {
            default = "0",
            help_key = "meta.field.api_version.help.pdns",
            key = "api_version",
            label = "",
            label_key = "meta.field.api_version.label",
            type = "number",
          },
        },
        id = "pdns",
        name = "PowerDNS",
      },
    },
  },
}

local TTL = 120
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

local function join_api(base, version, suffix)
  base = string.gsub(trim(base), "/+$", "")
  local path = suffix or ""
  if path ~= "" and string.sub(path, 1, 1) ~= "/" then path = "/" .. path end
  if version > 0 and not string.match(path, "^/api/v") then
    path = "/api/v" .. tostring(version) .. path
  end
  return base .. path
end

local function api_version(base, headers, configured)
  if configured > 0 then return configured end
  local response, err = lactssl.http.request({
    method = "GET",
    url = string.gsub(trim(base), "/+$", "") .. "/api",
    headers = headers,
    timeout_ms = 15000,
  })
  if err or not response.ok then return 0 end
  local data = decode(response)
  if type(data) ~= "table" then return 0 end
  local version = 0
  for _, item in ipairs(data) do
    local value = tonumber(item.version or 0) or 0
    if value > version then version = value end
  end
  return version
end

local function client_of(config)
  local api = lactssl.cfg.string(config, "api_url", "")
  if api == "" then return nil, "pdns api url is required" end
  local apiKey = lactssl.cfg.string(config, "api_key", "")
  if apiKey == "" then return nil, "pdns api key is required" end
  local server = lactssl.cfg.string(config, "server_name", "")
  if server == "" then server = "localhost" end
  local headers = { ["Accept"] = "application/json", ["X-Api-Key"] = apiKey }
  local version = api_version(api, headers, lactssl.cfg.int(config, "api_version", 0))
  return { api = api, server = server, headers = headers, version = version }
end

local function get_zone(client, zoneFqdn)
  local response, err = lactssl.http.request({
    method = "GET",
    url = join_api(client.api, client.version,
      "/servers/" .. segment(client.server) .. "/zones/" .. segment(zoneFqdn)),
    headers = client.headers,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("pdns get zone failed", response) end
  local zone = decode(response)
  if not zone then return nil, "pdns zone response is invalid" end

  if type(zone.rrsets) ~= "table" or (#zone.rrsets == 0 and type(zone.records) == "table" and #zone.records > 0) then
    zone.rrsets = {}
    for _, record in ipairs(zone.records or {}) do
      zone.rrsets[#zone.rrsets + 1] = { name = record.name, type = record.type, records = { record } }
    end
  end
  if zone.id == nil then zone.id = zoneFqdn end
  return zone
end

local function find_txt(zone, fqdn)
  for _, set in ipairs(zone.rrsets or {}) do
    if lower(set.type or "") == "txt"
      and (lower(set.name) == lower(fqdn) or lower(set.name) == lower(strip_dot(fqdn))) then
      return set
    end
  end
  return nil
end

local function copy_record(record)
  local out = {}
  if record.content ~= nil then out.content = record.content end
  if record.disabled ~= nil then out.disabled = record.disabled end
  if record.name ~= nil then out.name = record.name end
  if record.type ~= nil then out.type = record.type end
  if record.ttl ~= nil then out.ttl = record.ttl end
  return out
end

local function patch(client, zone, sets)
  local response, err = lactssl.http.request({
    method = "PATCH",
    url = join_api(client.api, client.version, "/servers/" .. segment(client.server)
      .. "/zones/" .. segment(zone.id)),
    headers = client.headers,
    json = { rrsets = sets },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok and response.status ~= 422 then return fail("pdns update records failed", response) end
  local data = decode(response)
  if data and trim(data.error or "") ~= "" then
    return nil, "pdns update records failed: " .. trim(data.error)
  end
  return true
end

local function notify(client, zone)
  if client.version < 1 then return true end
  local kind = lower(zone.kind or "")
  if kind ~= "master" and kind ~= "slave" then return true end
  local response, err = lactssl.http.request({
    method = "PUT",
    url = join_api(client.api, client.version, "/servers/" .. segment(client.server)
      .. "/zones/" .. segment(zone.id) .. "/notify"),
    headers = client.headers,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("pdns notify failed", response) end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local client, clientErr = client_of(ctx.config or {})
  if not client then return nil, clientErr end

  local challenge = lactssl.record.get(ctx)
  local zoneName, zoneErr = find_zone(challenge.fqdn)
  if not zoneName then return nil, zoneErr end
  local zoneFqdn = strip_dot(zoneName) .. "."

  local zone, getErr = get_zone(client, zoneFqdn)
  if not zone then return nil, getErr end
  local existing = find_txt(zone, challenge.fqdn)

  local name = challenge.fqdn
  if client.version == 0 then name = strip_dot(challenge.fqdn) end

  local records = {}
  if existing then
    for _, record in ipairs(existing.records or {}) do records[#records + 1] = copy_record(record) end
  end
  records[#records + 1] = {
    content = '"' .. challenge.value .. '"',
    disabled = false,
    name = name,
    type = "TXT",
    ttl = TTL,
  }

  local set = {
    name = existing and existing.name or name,
    type = "TXT",
    kind = "Master",
    changetype = "REPLACE",
    ttl = TTL,
    records = records,
  }

  local updated, updateErr = patch(client, zone, { set })
  if not updated then return nil, updateErr end
  return notify(client, zone)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local client, clientErr = client_of(ctx.config or {})
  if not client then return nil, clientErr end

  local challenge = lactssl.record.get(ctx)
  local zoneName, zoneErr = find_zone(challenge.fqdn)
  if not zoneName then return nil, zoneErr end
  local zoneFqdn = strip_dot(zoneName) .. "."

  local zone, getErr = get_zone(client, zoneFqdn)
  if not zone then return nil, getErr end

  local existing = find_txt(zone, challenge.fqdn)
  if not existing then return true end

  local quoted = '"' .. challenge.value .. '"'
  local records = {}
  for _, record in ipairs(existing.records or {}) do
    local content = tostring(record.content or "")
    local plain = string.gsub(string.gsub(content, '^"', ""), '"$', "")
    if content ~= quoted and plain ~= challenge.value then
      records[#records + 1] = copy_record(record)
    end
  end

  local set = { name = existing.name, type = "TXT" }
  if #records > 0 then
    set.kind = "Master"
    set.changetype = "REPLACE"
    set.ttl = TTL
    set.records = records
  else
    set.changetype = "DELETE"
  end

  local updated, updateErr = patch(client, zone, { set })
  if not updated then return nil, updateErr end
  return notify(client, zone)
end

return plugin
