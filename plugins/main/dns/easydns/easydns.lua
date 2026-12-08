-- lactssl-plugin-files: {"i18n.json":"f8e128cd190d5cf6d71aeca2e203e8ca343a5ba1cc59f06936ba7c4dcf9701fa","plugin.json":"aebd95b8d55104203fee27832986cceeb42e0de9d48bccd0f558da8e13e70fc7"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "easydns",
  name = "EasyDNS API",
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
            key = "easydns_endpoint",
            label = "Endpoint",
            type = "text",
          },
          {
            key = "easydns_token",
            label = "",
            label_key = "meta.field.token.label",
            secret = true,
            type = "password",
          },
          {
            key = "easydns_key",
            label = "Key",
            secret = true,
            type = "password",
          },
        },
        id = "easydns",
        name = "EasyDNS API",
      },
    },
  },
}

local default_endpoint = "https://rest.easydns.net"
local ttl = 300

local function unfqdn(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(text, 300)
end

local function credentials(ctx)
  local config = ctx.config or {}
  local token = lactssl.cfg.string(config, "easydns_token", "")
  local key = lactssl.cfg.string(config, "easydns_key", "")
  if token == "" or key == "" then
    return nil, nil, "easydns token and key are required"
  end
  local endpoint = lactssl.cfg.string(config, "easydns_endpoint", default_endpoint)
  endpoint = string.gsub(endpoint, "/+$", "")
  if endpoint == "" then endpoint = default_endpoint end
  return token, key, endpoint
end

local function call(ctx, method, path, payload)
  local token, key, endpoint = credentials(ctx)
  if not token then return nil, endpoint end
  local options = {
    method = method,
    url = endpoint .. path,
    query = { format = "json" },
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = lactssl.util.basic_auth(token, key),
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "easydns " .. action .. " returned invalid JSON"
  end
  return data
end

local function has_error(data)
  return data and data.error ~= nil and data.error ~= false
end

local function find_zone(ctx, fqdn)
  local name = string.lower(unfqdn(fqdn))
  local start = 1
  local last_error
  while true do
    local candidate = string.sub(name, start)
    if candidate == "" then break end
    local response, err = call(ctx, "GET", "/zones/records/all/" .. candidate, nil)
    if err then
      last_error = err
    elseif response.ok then
      local data, decodeErr = decode(response, "list zones")
      if data and not has_error(data) then return candidate end
      if decodeErr then last_error = decodeErr end
    else
      last_error = describe(response)
    end
    local dot = string.find(name, ".", start, true)
    if not dot then break end
    start = dot + 1
  end
  return nil, "easydns could not find a zone for " .. name .. (last_error and (": " .. last_error) or "")
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = string.lower(unfqdn(challenge.fqdn))

  local zone, zoneErr = find_zone(ctx, fqdn)
  if not zone then return nil, zoneErr end

  local suffix = "." .. zone
  local host = "@"
  if fqdn ~= zone then
    if string.sub(fqdn, -#suffix) ~= suffix then
      return nil, "easydns record " .. fqdn .. " is not inside zone " .. zone
    end
    host = string.sub(fqdn, 1, #fqdn - #suffix)
  end

  local response, err = call(ctx, "PUT", "/zones/records/add/" .. zone .. "/TXT", {
    domain = zone,
    host = host,
    type = "TXT",
    rdata = challenge.value,
    ttl = tostring(ttl),
    prio = "0",
  })
  if err then return nil, err end
  local data, decodeErr = decode(response, "add record")
  if decodeErr then return nil, decodeErr end
  if not response.ok or has_error(data) then
    return nil, "easydns add record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = string.lower(unfqdn(challenge.fqdn))

  local zone, zoneErr = find_zone(ctx, fqdn)
  if not zone then return nil, zoneErr end

  local response, err = call(ctx, "GET", "/zones/records/all/" .. zone, nil)
  if err then return nil, err end
  local data, decodeErr = decode(response, "list records")
  if decodeErr then return nil, decodeErr end
  if not response.ok or has_error(data) then
    return nil, "easydns list records failed: " .. describe(response)
  end

  local suffix = "." .. zone
  local host = "@"
  if fqdn ~= zone then host = string.sub(fqdn, 1, #fqdn - #suffix) end

  local records = data.data
  if type(records) ~= "table" then return true end
  for _, record in ipairs(records) do
    local record_type = string.upper(tostring(record.type or ""))
    local rdata = tostring(record.rdata or "")
    rdata = string.gsub(rdata, '^"', ""):gsub('"$', "")
    if record_type == "TXT"
      and string.lower(tostring(record.host or "")) == string.lower(host)
      and rdata == challenge.value
      and record.id ~= nil then
      local delResponse, delErr = call(ctx, "DELETE", "/zones/records/" .. zone .. "/" .. tostring(record.id), nil)
      if delErr then return nil, delErr end
      if delResponse.status ~= 404 and not delResponse.ok then
        return nil, "easydns delete record failed: " .. describe(delResponse)
      end
    end
  end
  return true
end

return plugin
