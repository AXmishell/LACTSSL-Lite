-- lactssl-plugin-files: {"i18n.json":"92beaac30f7d4d12ddcf2aa4f3d527646bc5d39a4c94139604da0bcb9cd1ce54","plugin.json":"701215e15a9bfa1fa370d0a41c1adc8b17645a9d387026c2b74096d4a652dcf0"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "poweradmin",
  name = "Poweradmin",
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
            key = "poweradmin_base_url",
            label = "Base URL",
            type = "text",
          },
          {
            key = "poweradmin_api_key",
            label = "API key",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "poweradmin",
        name = "Poweradmin",
      },
    },
  },
}

local TTL = 120

local function trim(value) return lactssl.util.trim(tostring(value or "")) end
local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end
local function lower(value) return string.lower(tostring(value or "")) end
local function segment(value) return lactssl.encoding.url_path_escape(tostring(value)) end

local function fail(prefix, response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  return nil, prefix .. ": HTTP " .. tostring(response and response.status or 0) .. " " .. body
end

local function decode(response)
  local body = trim(response and response.body or "")
  if body == "" then return nil end
  local data = lactssl.json.decode(body)
  if type(data) ~= "table" then return nil end
  return data
end

local function client_of(config)
  local base = string.gsub(lactssl.cfg.string(config, "poweradmin_base_url", ""), "/+$", "")
  local apiKey = lactssl.cfg.string(config, "poweradmin_api_key", "")
  if base == "" then return nil, "poweradmin base URL is required" end
  if apiKey == "" then return nil, "poweradmin api key is required" end
  return {
    base = base,
    headers = {
      ["Accept"] = "application/json",
      ["X-API-Key"] = apiKey,
    },
  }
end

local function request(client, method, path, payload)
  local options = {
    method = method,
    url = client.base .. path,
    headers = client.headers,
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function zone_list(data)
  if type(data) ~= "table" then return {} end
  if type(data.data) == "table" then
    if type(data.data.zones) == "table" then return data.data.zones end
    if #data.data > 0 then return data.data end
  end
  if type(data.zones) == "table" then return data.zones end
  if type(data.data) == "table" and #data.data > 0 then return data.data end
  return {}
end

local function find_zone(client, fqdn)
  local best = nil
  local page = 1
  while page <= 100 do
    local response, err = request(client, "GET",
      "/api/v2/zones?page=" .. tostring(page) .. "&per_page=100", nil)
    if err then return nil, err end
    if not response.ok then return nil, fail("poweradmin list zones failed", response) end
    local data = decode(response)
    if not data then return nil, "poweradmin zones response is invalid" end

    for _, zone in ipairs(zone_list(data)) do
      local name = lower(zone.name or "")
      if name ~= "" and (fqdn == name or lactssl.util.has_suffix(fqdn, "." .. name)) then
        if not best or #name > #best.name then
          best = { id = zone.id, name = name }
        end
      end
    end

    local pagination = data.pagination
    if type(pagination) ~= "table" then break end
    local current = tonumber(pagination.current_page or page) or page
    local last = tonumber(pagination.last_page or current) or current
    if current >= last then break end
    page = current + 1
  end

  if not best then return nil, "poweradmin zone not found for " .. fqdn end
  return best
end

local function record_list(data)
  if type(data) ~= "table" then return {} end
  if type(data.data) == "table" then
    if type(data.data.records) == "table" then return data.data.records end
    if #data.data > 0 then return data.data end
  end
  if type(data.records) == "table" then return data.records end
  return {}
end

local function unquote(value)
  local text = tostring(value or "")
  text = string.gsub(text, '^"', "")
  text = string.gsub(text, '"$', "")
  return text
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local client, clientErr = client_of(ctx.config or {})
  if not client then return nil, clientErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(client, lower(fqdn))
  if not zone then return nil, zoneErr end

  local response, err = request(client, "POST", "/api/v2/zones/" .. segment(zone.id) .. "/records", {
    name = fqdn,
    type = "TXT",
    content = challenge.value,
    ttl = TTL,
  })
  if err then return nil, err end
  if not response.ok then return fail("poweradmin create record failed", response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local client, clientErr = client_of(ctx.config or {})
  if not client then return nil, clientErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(strip_dot(challenge.fqdn))
  local zone, zoneErr = find_zone(client, fqdn)
  if not zone then return nil, zoneErr end

  local response, err = request(client, "GET", "/api/v2/zones/" .. segment(zone.id)
    .. "/records?type=TXT&name=" .. lactssl.encoding.url_encode(fqdn), nil)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then return fail("poweradmin list records failed", response) end

  local data = decode(response)
  if not data then return nil, "poweradmin records response is invalid" end
  for _, record in ipairs(record_list(data)) do
    local name = lower(strip_dot(record.name or ""))
    local content = tostring(record.content or "")
    if lower(record.type or "") == "txt"
      and name == fqdn
      and (content == challenge.value or unquote(content) == challenge.value)
      and record.id ~= nil then
      local deleted, deleteErr = request(client, "DELETE",
        "/api/v2/zones/" .. segment(zone.id) .. "/records/" .. segment(record.id), nil)
      if deleteErr then return nil, deleteErr end
      if deleted.status ~= 404 and not deleted.ok then
        return fail("poweradmin delete record failed", deleted)
      end
    end
  end
  return true
end

return plugin
