-- lactssl-plugin-files: {"i18n.json":"1fcbaa553284b9d66429b6c44adf3862ea2eb955f89c84b96a539c73e4810cf8","plugin.json":"d4558b60155f6268db0d987abcc53c1c35283302f81183cd57160bce1228a97b"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "feno",
  name = "FENO",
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
            key = "feno_api_key",
            label = "API key",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "feno",
        name = "FENO",
      },
    },
  },
}

local BASE = "https://api.feno.no/v1"
local TTL = 120

local function trim(value) return lactssl.util.trim(tostring(value or "")) end
local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end
local function lower(value) return string.lower(tostring(value or "")) end

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do labels[#labels + 1] = label end
  return labels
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

local function api_key(ctx)
  local key = lactssl.cfg.string(ctx.config or {}, "feno_api_key", "")
  if key == "" then return nil, "feno: feno_api_key is required" end
  return key
end

local function parse(response)
  local body = trim((response and response.body) or "")
  if body == "" then return nil end
  local data, err = lactssl.json.decode(body)
  if err then return nil, "feno: invalid response: " .. err end
  if type(data) ~= "table" then return nil, "feno: empty response" end
  if data.success == false then
    return nil, "feno: " .. tostring(data.error or "request failed") ..
      (data.code and (" (" .. tostring(data.code) .. ")") or "")
  end
  if data.data == nil then return {} end
  return data.data
end

local function call(key, method, path, payload)
  local options = {
    method = method,
    url = BASE .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. key,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end

  local response, err = lactssl.http.request(options)
  if err then return nil, err end
  if not response.ok then return nil, "feno: " .. method .. " " .. path .. " failed: " .. describe(response) end
  local data, parse_err = parse(response)
  if parse_err then return nil, parse_err end
  return data or {}
end

local function find_zone(key, fqdn)
  local labels = labels_of(strip_dot(fqdn))
  local last_err = nil
  for index = 1, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    if #labels_of(candidate) > 1 then
      local response, err = lactssl.http.request({
        method = "GET",
        url = BASE .. "/domains/" .. lactssl.encoding.url_path_escape(candidate),
        headers = {
          ["Accept"] = "application/json",
          ["Authorization"] = "Bearer " .. key,
        },
        timeout_ms = 30000,
      })
      if err then return nil, err end
      if response.status == 404 then
        last_err = "not found"
      elseif not response.ok then
        return nil, "feno: get domain failed: " .. describe(response)
      else
        local data, parse_err = parse(response)
        if parse_err then return nil, parse_err end
        if data.fenoNameservers ~= true then
          return nil, "feno: zone " .. candidate .. " does not use FENO nameservers"
        end
        return candidate
      end
    end
  end
  if last_err then
    return nil, "feno: no zone found for " .. strip_dot(fqdn) .. ": " .. last_err
  end
  return nil, "feno: no zone found for " .. strip_dot(fqdn)
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local key, err = api_key(ctx)
  if not key then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(key, challenge.fqdn)
  if not zone then return nil, zone_err end
  local sub = relative_name(challenge.fqdn, zone)

  local ok, create_err = call(key, "POST", "/domains/" .. lactssl.encoding.url_path_escape(zone) .. "/dns", {
    type = "TXT",
    name = sub,
    value = challenge.value,
    ttl = TTL,
  })
  if not ok then return nil, "feno: create record: " .. tostring(create_err) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local key, err = api_key(ctx)
  if not key then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(key, challenge.fqdn)
  if not zone then return nil, zone_err end
  local sub = relative_name(challenge.fqdn, zone)

  local data, list_err = call(key, "GET", "/domains/" .. lactssl.encoding.url_path_escape(zone) .. "/dns")
  if not data then return nil, list_err end

  local records = data.records or {}
  for _, record in ipairs(records) do
    if lower(record.type) == "txt"
      and tostring(record.name or "") == sub
      and tostring(record.value or "") == challenge.value then
      local record_id = record.id
      if record_id ~= nil then
        local ok, del_err = call(key, "DELETE",
          "/domains/" .. lactssl.encoding.url_path_escape(zone) .. "/dns/" .. tostring(record_id))
        if not ok then return nil, "feno: delete record: " .. tostring(del_err) end
        return true
      end
    end
  end

  lactssl.log.debug("feno: no matching TXT record for " .. strip_dot(challenge.fqdn))
  return true
end

return plugin
