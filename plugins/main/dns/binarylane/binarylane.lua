-- lactssl-plugin-files: {"i18n.json":"6b0b069d4f16ccb620aa9741c160e727fb3579543f4a6c56c1f3fb2ccab34f26","plugin.json":"0d60c451fd93e418c7c4459fa9286361fabc42f86281e39791ec1e5d599ce129"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "binarylane",
  name = "Binary Lane",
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
            key = "binarylane_api_token",
            label = "",
            label_key = "meta.field.api_token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "binarylane",
        name = "Binary Lane",
      },
    },
  },
}

local BASE = "https://api.binarylane.com.au/v2"
local TTL = 120

local function strip_dot(value)
  value = lactssl.util.trim(value or "")
  if value == "" then return "" end
  return (string.gsub(value, "%.$", ""))
end

local function suffixes(fqdn)
  local labels = {}
  for label in string.gmatch(strip_dot(fqdn), "[^.]+") do labels[#labels + 1] = label end
  local out = {}
  for index = 1, #labels do
    local name = table.concat(labels, ".", index, #labels)
    local first = string.match(name, "^[^.]+") or ""
    if string.sub(first, 1, 1) ~= "_" and string.find(name, ".", 1, true) then
      out[#out + 1] = name
    end
  end
  return out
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

local function headers(ctx)
  local token = lactssl.cfg.string(ctx.config or {}, "binarylane_api_token", "")
  if token == "" then return nil, "binarylane api token is required" end
  return { ["Authorization"] = "Bearer " .. token, ["Accept"] = "application/json" }
end

local function zone_names(body)
  local out = {}
  local list = body
  if type(body) == "table" then
    if type(body.domains) == "table" then
      list = body.domains
    elseif type(body.items) == "table" then
      list = body.items
    elseif type(body.data) == "table" then
      list = body.data
    end
  end
  if type(list) == "table" then
    for _, item in ipairs(list) do
      if type(item) == "table" then
        local name = item.name or item.domain
        if type(name) == "string" and name ~= "" then out[#out + 1] = name end
      end
    end
  end
  return out
end

local function list_zone_names(ctx, auth)
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE .. "/domains",
    query = { page = "1", per_page = "200" },
    headers = auth,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "binarylane list domains failed: " .. describe(response) end
  return zone_names(decode(response))
end

local function find_zone(ctx, auth, fqdn)
  local candidates = suffixes(fqdn)
  for _, candidate in ipairs(candidates) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = BASE .. "/domains/" .. segment(candidate),
      headers = auth,
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if response.ok then
      local data = decode(response)
      local name = candidate
      if type(data) == "table" then
        if type(data.domain) == "table" and type(data.domain.name) == "string" then
          name = data.domain.name
        elseif type(data.name) == "string" and data.name ~= "" then
          name = data.name
        end
      end
      return name
    end
  end
  local names, err = list_zone_names(ctx, auth)
  if not names then return nil, err end
  local best = nil
  for _, name in ipairs(names) do
    if ends_with(fqdn, name) and (best == nil or #name > #best) then best = name end
  end
  if best then return best end
  return nil, "binarylane zone not found for " .. strip_dot(fqdn)
end

local function record_list(body)
  local out = {}
  local list = body
  if type(body) == "table" then
    if type(body.domain_records) == "table" then
      list = body.domain_records
    elseif type(body.records) == "table" then
      list = body.records
    end
  end
  if type(list) == "table" then
    for _, item in ipairs(list) do
      if type(item) == "table" then out[#out + 1] = item end
    end
  end
  return out
end

local function list_records(auth, zone)
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE .. "/domains/" .. segment(zone) .. "/records",
    query = { type = "TXT", per_page = "200" },
    headers = auth,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "binarylane list records failed: " .. describe(response) end
  return record_list(decode(response))
end

local function name_matches(record, sub)
  local name = record.name
  if name == nil or name == "" then name = "@" end
  return string.lower(tostring(name)) == string.lower(sub)
end

local function resolve(ctx)
  local auth, err = headers(ctx)
  if not auth then return nil, err end
  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(ctx, auth, challenge.fqdn)
  if not zone then return nil, zoneErr end
  local sub = relative(challenge.fqdn, zone)
  if sub == "" then sub = "@" end
  return { auth = auth, challenge = challenge, zone = zone, sub = sub }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE .. "/domains/" .. segment(state.zone) .. "/records",
    headers = state.auth,
    json = {
      type = "TXT",
      name = state.sub,
      data = state.challenge.value,
      ttl = TTL,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "binarylane create record failed: " .. describe(response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local records, err = list_records(state.auth, state.zone)
  if not records then return nil, err end
  local target = nil
  for _, record in ipairs(records) do
    if name_matches(record, state.sub)
      and string.upper(tostring(record.type or "")) == "TXT"
      and tostring(record.data or "") == state.challenge.value then
      target = record
      break
    end
  end
  if not target then return true end
  local id = target.id
  if id == nil then return true end
  local response, httpErr = lactssl.http.request({
    method = "DELETE",
    url = BASE .. "/domains/" .. segment(state.zone) .. "/records/" .. segment(id),
    headers = state.auth,
    timeout_ms = 30000,
  })
  if httpErr then return nil, httpErr end
  if not response.ok and response.status ~= 404 then
    return nil, "binarylane delete record failed: " .. describe(response)
  end
  return true
end

return plugin
