-- lactssl-plugin-files: {"i18n.json":"0cd6489d7f0f11a38f47263da933fdd34f2e148e52903d206680dfbef5f4212d","plugin.json":"fb1ed415a556fdec3cfc69de69e570609db94aa33ca2894697a70fd7f463f742"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "bunny",
  name = "Bunny",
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
            key = "api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "bunny",
        name = "Bunny",
      },
    },
  },
}

local BASE = "https://api.bunny.net"
local TTL = 60

local function strip_dot(value)
  value = lactssl.util.trim(value or "")
  if value == "" then return "" end
  return (string.gsub(value, "%.$", ""))
end

local function ends_with(host, zone)
  host, zone = string.lower(host), string.lower(zone)
  if host == zone then return true end
  if #zone >= #host then return false end
  return string.sub(host, -#zone) == zone and string.sub(host, #host - #zone, #host - #zone) == "."
end

local function relative(fqdn, zone)
  local host, base = strip_dot(fqdn), strip_dot(zone)
  if string.lower(host) == string.lower(base) then return "" end
  if ends_with(host, base) then return string.sub(host, 1, #host - #base - 1) end
  return host
end

local function decode(response)
  local body = lactssl.util.trim((response and response.body) or "")
  if body == "" then return nil end
  return lactssl.json.decode(body)
end

local function describe(response)
  local body = lactssl.util.truncate_utf8(((response and response.body) or ""), 400)
  return "HTTP " .. tostring((response and response.status) or 0) .. " " .. tostring(body)
end

local function segment(value)
  return lactssl.encoding.url_path_escape(tostring(value))
end

local function headers_of(cfg)
  local key = lactssl.cfg.string(cfg, "api_key", "")
  if key == "" then return nil, "bunny api key is required" end
  return { ["AccessKey"] = key, ["Accept"] = "application/json" }
end

local function list_zones(headers)
  local zones = {}
  for page = 1, 50 do
    local response, err = lactssl.http.request({
      method = "GET",
      url = BASE .. "/dnszone",
      query = { page = tostring(page), per_page = "1000" },
      headers = headers,
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if not response.ok then return nil, "bunny list zones failed: " .. describe(response) end
    local data = decode(response) or {}
    for _, zone in ipairs(data.Items or {}) do zones[#zones + 1] = zone end
    if not data.HasMoreItems then break end
  end
  return zones
end

local function find_zone(headers, fqdn)
  local zones, err = list_zones(headers)
  if not zones then return nil, err end
  local best = nil
  for _, zone in ipairs(zones) do
    local domain = strip_dot(zone.Domain or "")
    if domain ~= "" and ends_with(fqdn, domain) and (best == nil or #domain > #strip_dot(best.Domain or "")) then
      best = zone
    end
  end
  if not best then return nil, "bunny zone not found for " .. strip_dot(fqdn) end
  return best
end

local function zone_records(headers, zone_id)
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE .. "/dnszone/" .. segment(zone_id),
    headers = headers,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "bunny get zone failed: " .. describe(response) end
  local data = decode(response) or {}
  return data.Records or {}
end

local function delete_record(headers, zone_id, record_id)
  local response, err = lactssl.http.request({
    method = "DELETE",
    url = BASE .. "/dnszone/" .. segment(zone_id) .. "/records/" .. segment(record_id),
    headers = headers,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok and response.status ~= 404 then
    return nil, "bunny delete record failed: " .. describe(response)
  end
  return true
end

local function resolve(ctx)
  local headers, err = headers_of(ctx.config or {})
  if not headers then return nil, err end
  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(headers, challenge.fqdn)
  if not zone then return nil, zoneErr end
  local sub = relative(challenge.fqdn, zone.Domain or "")
  return { headers = headers, challenge = challenge, zone = zone, sub = sub }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local response, err = lactssl.http.request({
    method = "PUT",
    url = BASE .. "/dnszone/" .. segment(state.zone.Id) .. "/records",
    headers = state.headers,
    json = {
      Type = 3,
      Name = state.sub,
      Value = state.challenge.value,
      Ttl = TTL,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "bunny create record failed: " .. describe(response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local records, err = zone_records(state.headers, state.zone.Id)
  if not records then return nil, err end
  local candidates = {}
  for _, record in ipairs(records) do
    local name = record.Name
    if name == nil then name = "" end
    if tonumber(record.Type) == 3 and string.lower(tostring(name)) == string.lower(state.sub) then
      candidates[#candidates + 1] = record
    end
  end
  if #candidates == 0 then return true end
  local matched = {}
  for _, record in ipairs(candidates) do
    if tostring(record.Value or "") == state.challenge.value then matched[#matched + 1] = record end
  end
  if #matched == 0 then matched = { candidates[1] } end
  for _, record in ipairs(matched) do
    local ok, deleteErr = delete_record(state.headers, state.zone.Id, record.Id)
    if not ok then return nil, deleteErr end
  end
  return true
end

return plugin
