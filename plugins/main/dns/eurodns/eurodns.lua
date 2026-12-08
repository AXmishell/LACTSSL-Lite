-- lactssl-plugin-files: {"i18n.json":"50f48ab88cbb83adffba08e7fc45685f2bd2f2bd3047b8cf0feaafa29d9d7bfd","plugin.json":"918515e87c4f4b677d69a63b6f9ac56d14b3b6628fb3730de3945b4e4228026d"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "eurodns",
  name = "EuroDNS",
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
            key = "eurodns_app_id",
            label = "App ID",
            required = true,
            type = "text",
          },
          {
            key = "eurodns_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "eurodns",
        name = "EuroDNS",
      },
    },
  },
}

local BASE = "https://rest-api.eurodns.com/dns-zones/"
local TTL = 600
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
  return nil, "eurodns: could not determine DNS zone for " .. name
end

local function relative_name(fqdn, zone)
  local name = strip_dot(fqdn)
  if name == zone then return "@" end
  if lactssl.util.has_suffix(name, "." .. zone) then
    return string.sub(name, 1, #name - #zone - 1)
  end
  return name
end

local function round_ttl(value)
  for _, candidate in ipairs({ 600, 900, 1800, 3600, 7200, 14400, 21600, 43200, 86400, 172800, 432000, 604800 }) do
    if value <= candidate then return candidate end
  end
  return 600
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

local function headers(ctx)
  local app_id = lactssl.cfg.string(ctx.config or {}, "eurodns_app_id", "")
  local api_key = lactssl.cfg.string(ctx.config or {}, "eurodns_api_key", "")
  if app_id == "" or api_key == "" then
    return nil, "eurodns: eurodns_app_id and eurodns_api_key are required"
  end
  return { ["X-APP-ID"] = app_id, ["X-API-KEY"] = api_key, ["Accept"] = "application/json" }
end

local function zone_url(zone)
  return BASE .. lactssl.encoding.url_path_escape(zone)
end

local function load_zone(http_headers, zone)
  local response, err = lactssl.http.request({
    method = "GET",
    url = zone_url(zone),
    headers = http_headers,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "eurodns: get zone failed: " .. describe(response) end
  local data, decode_err = decode(response)
  if decode_err then return nil, "eurodns: invalid zone response: " .. decode_err end
  if type(data) ~= "table" then return nil, "eurodns: empty zone response" end
  if type(data.records) ~= "table" then data.records = {} end
  if type(data.urlForwards) ~= "table" then data.urlForwards = {} end
  if type(data.mailForwards) ~= "table" then data.mailForwards = {} end
  return data
end

local function save_zone(http_headers, zone, data)
  local validated, check_err = lactssl.http.request({
    method = "POST",
    url = zone_url(zone) .. "/check",
    headers = http_headers,
    json = data,
    timeout_ms = 30000,
  })
  if check_err then return nil, check_err end
  if not validated.ok then return nil, "eurodns: validate zone failed: " .. describe(validated) end
  local check = decode(validated)
  if type(check) == "table" and type(check.report) == "table" and check.report.isValid == false then
    return nil, "eurodns: zone validation rejected the change"
  end

  local response, err = lactssl.http.request({
    method = "PUT",
    url = zone_url(zone),
    headers = http_headers,
    json = data,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "eurodns: save zone failed: " .. describe(response) end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local http_headers, err = headers(ctx)
  if not http_headers then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(challenge.fqdn)
  if not zone then return nil, zone_err end
  local sub = relative_name(challenge.fqdn, zone)

  local data, load_err = load_zone(http_headers, zone)
  if not data then return nil, load_err end

  table.insert(data.records, {
    type = "TXT",
    host = sub,
    ttl = round_ttl(TTL),
    rdata = challenge.value,
  })

  return save_zone(http_headers, zone, data)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local http_headers, err = headers(ctx)
  if not http_headers then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(challenge.fqdn)
  if not zone then return nil, zone_err end
  local sub = relative_name(challenge.fqdn, zone)

  local data, load_err = load_zone(http_headers, zone)
  if not data then return nil, load_err end

  local kept = {}
  local removed = 0
  for _, record in ipairs(data.records) do
    local match = lower(record.type) == "txt"
      and tostring(record.host or "") == sub
      and tostring(record.rdata or "") == challenge.value
    if match then
      removed = removed + 1
    else
      kept[#kept + 1] = record
    end
  end

  if removed == 0 then
    lactssl.log.debug("eurodns: no matching TXT record for " .. strip_dot(challenge.fqdn))
    return true
  end

  data.records = kept
  return save_zone(http_headers, zone, data)
end

return plugin
