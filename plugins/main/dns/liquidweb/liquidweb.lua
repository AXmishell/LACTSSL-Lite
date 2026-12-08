-- lactssl-plugin-files: {"i18n.json":"a9a68674430ada59b3a8a1674576dc607ee1b18b69e90642c985fb0e96e7df11","plugin.json":"76ae46104a5ba8ea0caecb70e59ac2b3dc705ff00e050d4e40e08e2ed605ba80"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "liquidweb",
  name = "Liquid Web",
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
            key = "liquid_web_username",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "liquid_web_password",
            label = "",
            label_key = "meta.field.password.label",
            secret = true,
            type = "password",
          },
          {
            key = "liquid_web_url",
            label = "URL",
            type = "text",
          },
          {
            key = "liquid_web_zone",
            label = "Zone",
            type = "text",
          },
        },
        id = "liquidweb",
        name = "Liquid Web",
      },
    },
  },
}

local DEFAULT_BASE = "https://api.liquidweb.com"
local TTL = 300

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return string.gsub(trim(value), "%.$", "")
end

local function lower(value)
  return string.lower(strip_dot(value))
end

local function fail(prefix, response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  return nil, prefix .. ": HTTP " .. tostring(response and response.status or 0) .. " " .. body
end

local function id_str(value)
  local number = tonumber(value)
  if not number then return tostring(value or "") end
  return string.format("%.0f", number)
end

local function base_url(config)
  local base = trim(lactssl.cfg.string(config, "liquid_web_url", ""))
  if base == "" then base = DEFAULT_BASE end
  return (string.gsub(base, "/+$", ""))
end

local function credentials(config)
  local username = lactssl.cfg.string(config, "liquid_web_username", "")
  local password = lactssl.cfg.string(config, "liquid_web_password", "")
  if username == "" or password == "" then
    return nil, "liquidweb username and password are required"
  end
  return username, password
end

local function call(base, username, password, method, params)
  local response, err = lactssl.http.request({
    method = "POST",
    url = base .. "/" .. method,
    headers = {
      ["Authorization"] = lactssl.util.basic_auth(username, password),
      ["Accept"] = "application/json",
    },
    json = { params = params },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("liquidweb " .. method .. " failed", response) end

  local data, decodeErr = lactssl.json.decode(response.body)
  if decodeErr then return nil, "liquidweb response is invalid: " .. tostring(decodeErr) end
  if type(data) ~= "table" then return nil, "liquidweb response is invalid" end
  if type(data.error_class) == "string" and data.error_class ~= "" then
    return nil, "liquidweb " .. method .. " failed: " .. data.error_class .. ": "
      .. tostring(data.full_message or data.error or "")
  end
  return data
end

local function list_zones(base, username, password)
  local zones = {}
  local page = 1
  while page <= 20 do
    local data, err = call(base, username, password, "bleed/Network/DNS/Zone/list",
      { page_num = page })
    if not data then return nil, err end
    if type(data.items) == "table" then
      for _, zone in ipairs(data.items) do zones[#zones + 1] = zone end
    end
    local total = tonumber(data.page_total) or 1
    if page >= total then break end
    page = page + 1
  end
  return zones
end

local function find_zone(config, base, username, password, fqdn)
  local configured = strip_dot(lactssl.cfg.string(config, "liquid_web_zone", ""))
  if configured ~= "" then return configured end

  local zones, err = list_zones(base, username, password)
  if not zones then return nil, err end

  local target = lower(fqdn)
  local matched, matchedName
  for _, zone in ipairs(zones) do
    local name = lower(zone.name or "")
    if name ~= "" and (target == name or lactssl.util.has_suffix(target, "." .. name)) then
      if not matched or #name > #matchedName then
        matched = name
        matchedName = name
      end
    end
  end
  if not matched then
    return nil, "liquidweb could not find a zone for " .. strip_dot(fqdn)
  end
  return matched
end

local function list_records(base, username, password, zone)
  local records = {}
  local page = 1
  while page <= 20 do
    local data, err = call(base, username, password, "v1/Network/DNS/Record/list",
      { zone = zone, page_num = page })
    if not data then return nil, err end
    if type(data.items) == "table" then
      for _, record in ipairs(data.items) do records[#records + 1] = record end
    end
    local total = tonumber(data.page_total) or 1
    if page >= total then break end
    page = page + 1
  end
  return records
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = ctx.config or {}
  local username, password, credErr = credentials(config)
  if not username then return nil, credErr end
  local base = base_url(config)

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(config, base, username, password, fqdn)
  if not zone then return nil, zoneErr end

  local data, err = call(base, username, password, "v1/Network/DNS/Record/create", {
    name = fqdn,
    rdata = '"' .. challenge.value .. '"',
    type = "TXT",
    zone = zone,
    ttl = TTL,
  })
  if not data then return nil, err end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = ctx.config or {}
  local username, password, credErr = credentials(config)
  if not username then return nil, credErr end
  local base = base_url(config)

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(config, base, username, password, fqdn)
  if not zone then return nil, zoneErr end

  local records, err = list_records(base, username, password, zone)
  if not records then return nil, err end

  local quoted = '"' .. challenge.value .. '"'
  local matched
  for _, record in ipairs(records) do
    if record.type == "TXT" and strip_dot(record.name or "") == fqdn
      and (record.rdata == quoted or record.rdata == challenge.value) then
      matched = record
      break
    end
  end

  if not matched then
    lactssl.log.debug("liquidweb: no matching TXT record for " .. fqdn)
    return true
  end

  local data, deleteErr = call(base, username, password, "v1/Network/DNS/Record/delete", {
    id = tonumber(matched.id) or matched.id,
  })
  if not data then return nil, deleteErr end
  return true
end

return plugin
