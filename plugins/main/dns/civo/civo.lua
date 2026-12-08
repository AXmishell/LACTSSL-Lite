-- lactssl-plugin-files: {"i18n.json":"644f85477a6afdc8d534c82f825b6672ee4798d91ff161abbd112343876d8cf4","plugin.json":"546c0a3bf50779807c8d2963468a6e1fd9b501f6d13776989084ee93b639fa3c"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "civo",
  name = "Civo",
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
            key = "civo_token",
            label = "",
            label_key = "meta.field.token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "civo",
        name = "Civo",
      },
    },
  },
}

local BASE = "https://api.civo.com/v2"
local REGION = "LON1"
local TTL = 600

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
  local token = lactssl.cfg.string(cfg, "civo_token", "")
  if token == "" then return nil, "civo token is required" end
  return { ["Authorization"] = "Bearer " .. token, ["Accept"] = "application/json" }
end

local function list_domains(headers)
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE .. "/dns",
    query = { region = REGION },
    headers = headers,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "civo list domains failed: " .. describe(response) end
  local data = decode(response)
  if type(data) ~= "table" then return nil, "civo list domains returned an invalid response" end
  return data
end

local function find_zone(headers, fqdn)
  local domains, err = list_domains(headers)
  if not domains then return nil, err end
  local best = nil
  for _, domain in ipairs(domains) do
    local name = strip_dot(domain.name or "")
    if name ~= "" and ends_with(fqdn, name) and (best == nil or #name > #strip_dot(best.name or "")) then
      best = domain
    end
  end
  if not best then return nil, "civo zone not found for " .. strip_dot(fqdn) end
  return best
end

local function list_records(headers, domain_id)
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE .. "/dns/" .. segment(domain_id) .. "/records",
    query = { region = REGION },
    headers = headers,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "civo list records failed: " .. describe(response) end
  local data = decode(response)
  if type(data) ~= "table" then return nil, "civo list records returned an invalid response" end
  return data
end

local function resolve(ctx)
  local headers, err = headers_of(ctx.config or {})
  if not headers then return nil, err end
  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(headers, challenge.fqdn)
  if not zone then return nil, zoneErr end
  local sub = relative(challenge.fqdn, zone.name or "")
  return { headers = headers, challenge = challenge, zone = zone, sub = sub }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE .. "/dns/" .. segment(state.zone.id) .. "/records",
    headers = state.headers,
    json = {
      name = state.sub,
      value = state.challenge.value,
      type = "TXT",
      ttl = TTL,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "civo create record failed: " .. describe(response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local records, err = list_records(state.headers, state.zone.id)
  if not records then return nil, err end
  local target = nil
  for _, record in ipairs(records) do
    local name = record.name
    if name == nil then name = "" end
    if string.lower(tostring(name)) == string.lower(state.sub)
      and string.upper(tostring(record.type or "")) == "TXT"
      and tostring(record.value or "") == state.challenge.value then
      target = record
      break
    end
  end
  if not target then return true end
  local domainID = target.domain_id
  if domainID == nil or domainID == "" then domainID = state.zone.id end
  local response, httpErr = lactssl.http.request({
    method = "DELETE",
    url = BASE .. "/dns/" .. segment(domainID) .. "/records/" .. segment(target.id),
    query = { region = REGION },
    headers = state.headers,
    timeout_ms = 30000,
  })
  if httpErr then return nil, httpErr end
  if not response.ok and response.status ~= 404 then
    return nil, "civo delete record failed: " .. describe(response)
  end
  return true
end

return plugin
