-- lactssl-plugin-files: {"i18n.json":"496d7a11eefa4fbe65a480ca16f3990c53f554ae4db8894c9d221cd7530a1141","plugin.json":"dfeba25ceff16c3aa5fc3cac5c034e31868e2769b6077ba690ac6438b38619f6"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "infomaniak",
  name = "Infomaniak",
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
            key = "infomaniak_endpoint",
            label = "Endpoint",
            type = "text",
          },
          {
            key = "infomaniak_access_token",
            label = "",
            label_key = "meta.field.token.label",
            type = "password",
          },
        },
        id = "infomaniak",
        name = "Infomaniak",
      },
    },
  },
}

local default_base_url = "https://api.infomaniak.com"
local ttl = 300

local function unfqdn(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function labels_of(name)
  local labels = {}
  for label in string.gmatch(name, "[^.]+") do labels[#labels + 1] = label end
  return labels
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
    return nil, "infomaniak " .. action .. " returned invalid JSON"
  end
  return data
end

local function settings(ctx)
  local config = ctx.config or {}
  local token = lactssl.cfg.string(config, "infomaniak_access_token", "")
  if token == "" then return nil, "infomaniak access token is required" end
  local base_url = lactssl.cfg.string(config, "infomaniak_endpoint", "")
  if base_url == "" then base_url = default_base_url end
  base_url = string.gsub(base_url, "/+$", "")
  return { token = token, base_url = base_url }
end

local function request(ctx, method, path, query, payload)
  local conf, conf_err = settings(ctx)
  if not conf then return nil, conf_err end
  local options = {
    method = method,
    url = conf.base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. conf.token,
    },
    timeout_ms = 30000,
  }
  if query then options.query = query end
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function zone_path(zone)
  return "/2/zones/" .. lactssl.encoding.url_path_escape(unfqdn(zone))
end

local function zone_exists(ctx, zone)
  local response, err = request(ctx, "GET", zone_path(zone) .. "/exists", nil, nil)
  if not response then return nil, err end

  local data = decode(response, "zone exists")
  if not response.ok then
    local body = string.lower(tostring((data and data.error and data.error.code) or ""))
    if response.status == 404 or string.find(body, "object_not_found", 1, true) then
      return false
    end
    local raw = string.lower(tostring(response.body or ""))
    if string.find(raw, "object_not_found", 1, true) then return false end
    return nil, "infomaniak zone check failed: " .. describe(response)
  end
  if not data then return nil, "infomaniak zone check returned invalid data" end
  if data.result ~= "success" then
    local code = tostring((data.error and data.error.code) or "")
    if code == "object_not_found" then return false end
    return nil, "infomaniak zone check failed: " .. describe(response)
  end
  return data.data == true
end

local function find_zone(ctx, fqdn)
  local labels = labels_of(string.lower(unfqdn(fqdn)))
  for index = 1, #labels do
    local candidate = table.concat(labels, ".", index)
    local exists, err = zone_exists(ctx, candidate)
    if exists == nil then return nil, err end
    if exists then return candidate end
  end
  return nil
end

local function subdomain(fqdn, zone)
  local name = string.lower(unfqdn(fqdn))
  local z = string.lower(unfqdn(zone))
  if name == z then return "@" end
  local suffix = "." .. z
  if name:sub(-#suffix) == suffix then return name:sub(1, #name - #suffix) end
  return name
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local conf, conf_err = settings(ctx)
  if not conf then return nil, conf_err end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(ctx, challenge.fqdn)
  if not zone then
    return nil, zone_err or ("infomaniak zone not found for " .. unfqdn(challenge.fqdn))
  end

  local source = subdomain(challenge.fqdn, zone)
  local response, err = request(ctx, "POST", zone_path(zone) .. "/records",
    { ["with"] = "idn" }, {
      source = source,
      target = challenge.value,
      ttl = ttl,
      type = "TXT",
    })
  if not response then return nil, err end
  if not response.ok then
    return nil, "infomaniak create record failed: " .. describe(response)
  end
  local data = decode(response, "create record")
  if not data then return nil, "infomaniak create record returned invalid data" end
  if data.result ~= "success" then
    return nil, "infomaniak create record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local conf, conf_err = settings(ctx)
  if not conf then return nil, conf_err end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(ctx, challenge.fqdn)
  if not zone then
    if zone_err then return nil, zone_err end
    return true
  end

  local source = subdomain(challenge.fqdn, zone)
  local response, err = request(ctx, "GET", zone_path(zone) .. "/records",
    { ["with"] = "idn", types = "TXT" }, nil)
  if not response then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "infomaniak list records failed: " .. describe(response)
  end

  local data = decode(response, "list records")
  if not data then return nil, "infomaniak list records returned invalid data" end
  if data.result ~= "success" then
    return nil, "infomaniak list records failed: " .. describe(response)
  end
  local items = data.data
  if type(items) ~= "table" then return nil, "infomaniak list records returned no data" end

  local record_id
  for _, record in ipairs(items) do
    if type(record) == "table" and string.lower(tostring(record.type or "")) == "txt" then
      local record_source = string.lower(unfqdn(tostring(record.source or "")))
      local target = tostring(record.target or "")
      if (record_source == source or record_source == string.lower(unfqdn(challenge.fqdn)))
        and (target == challenge.value or target == '"' .. challenge.value .. '"') then
        record_id = record.id
        break
      end
    end
  end
  if record_id == nil then return true end

  local deleted, delete_err = request(ctx, "DELETE", zone_path(zone) .. "/records/" .. tostring(record_id), nil, nil)
  if not deleted then return nil, delete_err end
  if deleted.status == 404 then return true end
  if not deleted.ok then
    local message = describe(deleted)
    local lower = string.lower(message)
    if string.find(lower, "not found", 1, true) or string.find(lower, "does not exist", 1, true) then
      return true
    end
    return nil, "infomaniak delete record failed: " .. message
  end
  return true
end

return plugin
