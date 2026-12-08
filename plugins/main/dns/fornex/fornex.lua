-- lactssl-plugin-files: {"i18n.json":"dc5c0149b2e0eeaa61d2f344c9eb8ed8c0c9cbcec76ea3750d3949d12a991507","plugin.json":"e743037243a0cb41f02067ea0a5b3bfd38cc73d6dea74ed0d075cedbd0436d63"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "fornex",
  name = "Fornex",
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
            key = "fornex_api_key",
            label = "API key",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "fornex",
        name = "Fornex",
      },
    },
  },
}

local BASE = "https://fornex.com/api"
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

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function suffix_ok(zone, fqdn)
  return zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone)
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
  for _, url in ipairs(DOH_URLS) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = url,
      query = { name = name, type = "SOA" },
      headers = { ["Accept"] = "application/dns-json" },
      timeout_ms = 8000,
    })
    if not err and response.ok then
      local data = lactssl.json.decode(response.body)
      if type(data) == "table" then
        local owner = soa_name(data)
        if owner and owner ~= "" then return owner end
      end
    end
  end
  return nil
end

local function find_zone(fqdn)
  local name = strip_dot(fqdn)
  local owner = lookup_soa(name)
  if owner and suffix_ok(owner, name) then return owner end
  local labels = labels_of(name)
  for index = 2, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    owner = lookup_soa(candidate)
    if owner and suffix_ok(owner, candidate) then return owner end
  end
  if #labels >= 2 then
    return table.concat(labels, ".", #labels - 1, #labels)
  end
  return nil, "fornex: could not determine DNS zone for " .. name
end

local function relative_name(fqdn, zone)
  local name = strip_dot(fqdn)
  if name == zone then return "" end
  if lactssl.util.has_suffix(name, "." .. zone) then
    return string.sub(name, 1, #name - #zone - 1)
  end
  return name
end

local function describe(response)
  return "HTTP " .. tostring((response and response.status) or 0) .. " " ..
    lactssl.util.truncate_utf8(trim((response and response.body) or ""), 300)
end

local function decode(response)
  local body = trim((response and response.body) or "")
  if body == "" then return nil end
  local data, err = lactssl.json.decode(body)
  if err then return nil, err end
  return data
end

local function headers(key)
  return {
    ["Accept"] = "application/json",
    ["Api-Key"] = key,
    ["Authorization"] = "Api-Key " .. key,
  }
end

local function api_key(ctx)
  local key = lactssl.cfg.string(ctx.config or {}, "fornex_api_key", "")
  if key == "" then return nil, "fornex: fornex_api_key is required" end
  return key
end

local function entries_url(zone)
  return BASE .. "/dns/domain/" .. lactssl.encoding.url_path_escape(zone) .. "/entry_set"
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local key, err = api_key(ctx)
  if not key then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(challenge.fqdn)
  if not zone then return nil, zone_err end
  local sub = relative_name(challenge.fqdn, zone)

  local response, http_err = lactssl.http.request({
    method = "POST",
    url = entries_url(zone),
    headers = headers(key),
    json = {
      host = sub,
      type = "TXT",
      ttl = TTL,
      value = challenge.value,
    },
    timeout_ms = 30000,
  })
  if http_err then return nil, http_err end
  if not response.ok then return nil, "fornex: create record failed: " .. describe(response) end
  return true
end

local function entry_matches(entry, sub, value, fqdn)
  if lower(entry.type) ~= "txt" then return false end
  if tostring(entry.value or "") ~= value then return false end
  local host = strip_dot(entry.host or "")
  return host == sub or host == "" or host == fqdn or host == "@"
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local key, err = api_key(ctx)
  if not key then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(challenge.fqdn)
  if not zone then return nil, zone_err end
  local sub = relative_name(challenge.fqdn, zone)

  local candidates = { entries_url(zone), BASE .. "/dns/domain/" .. lactssl.encoding.url_path_escape(zone) .. "/entry" }
  local entries = nil
  local list_err = nil

  for _, url in ipairs(candidates) do
    local response, http_err = lactssl.http.request({
      method = "GET",
      url = url,
      headers = headers(key),
      timeout_ms = 30000,
    })
    if http_err then return nil, http_err end
    if response.ok then
      local data, decode_err = decode(response)
      if decode_err then return nil, "fornex: invalid entries response: " .. decode_err end
      if type(data) == "table" then
        if type(data.results) == "table" then
          entries = data.results
        elseif #data > 0 then
          entries = data
        elseif type(data.entries) == "table" then
          entries = data.entries
        else
          entries = {}
        end
      else
        entries = {}
      end
      break
    end
    if response.status ~= 404 and response.status ~= 405 then
      list_err = "fornex: list records failed: " .. describe(response)
    end
  end

  if not entries then
    return nil, list_err or "fornex: could not list DNS entries"
  end

  for _, entry in ipairs(entries) do
    if entry_matches(entry, sub, challenge.value, strip_dot(challenge.fqdn)) and entry.id ~= nil then
      local response, del_err = lactssl.http.request({
        method = "DELETE",
        url = entries_url(zone) .. "/" .. tostring(entry.id),
        headers = headers(key),
        timeout_ms = 30000,
      })
      if del_err then return nil, del_err end
      if not response.ok and response.status ~= 404 then
        return nil, "fornex: delete record failed: " .. describe(response)
      end
      return true
    end
  end

  lactssl.log.debug("fornex: no matching TXT record for " .. strip_dot(challenge.fqdn))
  return true
end

return plugin
