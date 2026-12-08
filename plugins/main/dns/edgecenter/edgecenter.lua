-- lactssl-plugin-files: {"i18n.json":"ae03ed05a1c71322f30857df3ece5564a711be590a9e781e1a7869018dfc80cc","plugin.json":"bacbee589296388bb729eb129295a459e6c0370a4c435592110e54dcd55d0b89"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "edgecenter",
  name = "EdgeCenter",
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
            key = "edgecenter_permanent_api_token",
            label = "Edgecenter Permanent API Token",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "edgecenter",
        name = "EdgeCenter",
      },
    },
  },
}

local base_url = "https://api.edgecenter.ru/dns"
local ttl = 300

local function unfqdn(name)
  return (string.gsub(name or "", "%.$", ""))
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
    return nil, "edgecenter " .. action .. " returned invalid JSON"
  end
  return data
end

local function request(ctx, method, path, payload)
  local token = lactssl.cfg.string(ctx.config or {}, "edgecenter_permanent_api_token", "")
  if token == "" then return nil, "edgecenter permanent api token is required" end
  local options = {
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "APIKey " .. token,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function find_zone(ctx, fqdn)
  local name = string.lower(unfqdn(fqdn))
  local start = 1
  local last_error
  while true do
    local candidate = string.sub(name, start)
    if candidate == "" then break end
    local response, err = request(ctx, "GET", "/v2/zones/" .. candidate, nil)
    if err then
      last_error = err
    elseif response.ok then
      local data = decode(response, "get zone")
      if data then
        local zone = data.name
        if zone and tostring(zone) ~= "" then return string.lower(unfqdn(tostring(zone))) end
        return candidate
      end
    else
      last_error = describe(response)
    end
    local dot = string.find(name, ".", start, true)
    if not dot then break end
    start = dot + 1
  end
  return nil, "edgecenter could not find a zone for " .. name .. (last_error and (": " .. last_error) or "")
end

local function current_records(response)
  local data = decode(response, "get rrset")
  local values = {}
  if not data then return values end
  local records = data.resource_records
  if type(records) == "table" then
    for _, record in ipairs(records) do
      local contents = record.content
      if type(contents) == "table" then
        for _, content in ipairs(contents) do
          values[#values + 1] = tostring(content)
        end
      elseif contents ~= nil then
        values[#values + 1] = tostring(contents)
      end
    end
  end
  return values
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local name = string.lower(unfqdn(challenge.fqdn))

  local zone, zoneErr = find_zone(ctx, name)
  if not zone then return nil, zoneErr end

  local path = "/v2/zones/" .. zone .. "/" .. name .. "/TXT"
  local existing, getErr = request(ctx, "GET", path, nil)
  if getErr then return nil, getErr end

  local values = {}
  if existing.ok then
    values = current_records(existing)
  end

  local found = false
  for _, value in ipairs(values) do
    if value == challenge.value then found = true end
  end
  if found then return true end
  values[#values + 1] = challenge.value

  local records = {}
  for _, value in ipairs(values) do
    records[#records + 1] = { content = { value } }
  end
  local payload = { ttl = ttl, resource_records = records }

  local response, err
  if existing.ok then
    response, err = request(ctx, "PUT", path, payload)
  else
    response, err = request(ctx, "POST", path, payload)
  end
  if err then return nil, err end
  if not response.ok then
    return nil, "edgecenter add record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local name = string.lower(unfqdn(challenge.fqdn))

  local zone, zoneErr = find_zone(ctx, name)
  if not zone then return nil, zoneErr end

  local path = "/v2/zones/" .. zone .. "/" .. name .. "/TXT"
  local response, err = request(ctx, "DELETE", path, nil)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "edgecenter delete record failed: " .. describe(response)
  end
  return true
end

return plugin
