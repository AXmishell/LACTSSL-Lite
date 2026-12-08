-- lactssl-plugin-files: {"i18n.json":"67a6ca259c77547528e624c370de6b9cf0bf67fe1b2e67ce449d7e605674c80f","plugin.json":"306dea3e02cc240aa39e67e641ea5246fd914f076469a8607de718e4c8b3d65d"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "gcore",
  name = "Gcore",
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
            key = "gcore_permanent_api_token",
            label = "Gcore Permanent API Token",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "gcore",
        name = "Gcore",
      },
    },
  },
}

local BASE_URL = "https://api.gcore.com/dns"
local TTL = 120

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function unfqdn(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function lower(value)
  return string.lower(unfqdn(value))
end

local function describe(response)
  local body = trim(response and response.body or "")
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(body, 300)
end

local function decode(response, action)
  if response.body == nil or trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "gcore " .. action .. " returned invalid JSON"
  end
  return data
end

local function request(ctx, method, path, payload)
  local token = lactssl.cfg.string(ctx.config or {}, "gcore_permanent_api_token", "")
  if token == "" then return nil, "gcore permanent api token is required" end
  local options = {
    method = method,
    url = BASE_URL .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "APIKey " .. token,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function candidates(fqdn)
  local name = lower(fqdn)
  local out = {}
  local start = 1
  while true do
    local candidate = string.sub(name, start)
    if candidate == "" then break end
    out[#out + 1] = candidate
    local dot = string.find(name, ".", start, true)
    if not dot then break end
    start = dot + 1
  end
  return out
end

local function find_zone(ctx, fqdn)
  local lastErr
  for _, candidate in ipairs(candidates(fqdn)) do
    local response, err = request(ctx, "GET", "/v2/zones/" .. candidate, nil)
    if err then
      lastErr = err
    elseif response.ok then
      local data = decode(response, "get zone")
      if data and trim(data.name or "") ~= "" then return lower(data.name) end
      return candidate
    elseif response.status ~= 404 then
      lastErr = "get zone failed: " .. describe(response)
    end
  end
  return nil, "gcore could not find a zone for " .. lower(fqdn) .. (lastErr and (": " .. lastErr) or "")
end

local function values_of(response)
  local data = decode(response, "get rrset")
  local out = {}
  if not data then return out end
  local records = data.resource_records
  if type(records) ~= "table" then return out end
  for _, record in ipairs(records) do
    local contents = record and record.content
    if type(contents) == "table" then
      for _, content in ipairs(contents) do
        out[#out + 1] = tostring(content)
      end
    elseif contents ~= nil then
      out[#out + 1] = tostring(contents)
    end
  end
  return out
end

local function same_value(actual, expected)
  return actual == expected or actual == '"' .. expected .. '"'
end

local function rrset_path(zone, fqdn)
  return "/v2/zones/" .. lactssl.encoding.url_path_escape(zone)
    .. "/" .. lactssl.encoding.url_path_escape(fqdn) .. "/TXT"
end

local function payload(values)
  local records = {}
  for _, value in ipairs(values) do
    records[#records + 1] = { content = { value } }
  end
  return { ttl = TTL, resource_records = lactssl.json.array(records) }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone, zoneErr = find_zone(ctx, fqdn)
  if not zone then return nil, zoneErr end

  local path = rrset_path(zone, fqdn)
  local existing, getErr = request(ctx, "GET", path, nil)
  if getErr then return nil, getErr end

  local values = {}
  local exists = false
  if existing.status ~= 404 then
    if not existing.ok then return nil, "gcore get txt records failed: " .. describe(existing) end
    values = values_of(existing)
    for _, value in ipairs(values) do
      if same_value(value, challenge.value) then exists = true end
    end
  end
  if exists then return true end

  values[#values + 1] = challenge.value
  local response, err
  if existing.status == 404 then
    response, err = request(ctx, "POST", path, payload(values))
  else
    response, err = request(ctx, "PUT", path, payload(values))
  end
  if err then return nil, err end
  if not response.ok then
    return nil, "gcore add txt record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone, zoneErr = find_zone(ctx, fqdn)
  if not zone then return nil, zoneErr end

  local path = rrset_path(zone, fqdn)
  local response, err = request(ctx, "GET", path, nil)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "gcore get txt records failed: " .. describe(response)
  end

  local remaining = {}
  local changed = false
  for _, value in ipairs(values_of(response)) do
    if same_value(value, challenge.value) then
      changed = true
    else
      remaining[#remaining + 1] = value
    end
  end
  if not changed then return true end

  local result, resultErr
  if #remaining == 0 then
    result, resultErr = request(ctx, "DELETE", path, nil)
  else
    result, resultErr = request(ctx, "PUT", path, payload(remaining))
  end
  if resultErr then return nil, resultErr end
  if result.status == 404 then return true end
  if not result.ok then
    return nil, "gcore remove txt record failed: " .. describe(result)
  end
  return true
end

return plugin
