-- lactssl-plugin-files: {"i18n.json":"521b5e1f849a1601b971de65d7e6b7895422715d8b5beee14a12226701d36a32","plugin.json":"88af4690f3bb01ae726bb6c34b9df62dfe308fe83173ab6836882f5f12287ed9"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "connbyte",
  name = "Connbyte",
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
            key = "connbyte_token",
            label = "Token",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "connbyte",
        name = "Connbyte",
      },
    },
  },
}

local base_url = "https://api.connbyte.com"

local function trim_dot(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function truncate(text)
  text = lactssl.util.trim(text or "")
  if #text > 300 then
    return string.sub(text, 1, 300) .. "..."
  end
  return text
end

local function decode(body)
  if not body or lactssl.util.trim(body) == "" then
    return nil
  end
  return lactssl.json.decode(body)
end

local function candidates(fqdn)
  local domain = trim_dot(fqdn)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do
    labels[#labels + 1] = label
  end
  local out = {}
  if #labels >= 2 then
    for index = 1, #labels - 1 do
      if string.sub(labels[index], 1, 1) ~= "_" then
        local suffix = {}
        for position = index, #labels do
          suffix[#suffix + 1] = labels[position]
        end
        out[#out + 1] = lactssl.util.join(suffix, ".")
      end
    end
  end
  return out
end

local function subdomain(fqdn, zone)
  local name = trim_dot(fqdn)
  local apex = trim_dot(zone)
  if string.lower(name) == string.lower(apex) then
    return "@"
  end
  local suffix = "." .. apex
  if string.lower(string.sub(name, -#suffix)) == string.lower(suffix) then
    return string.sub(name, 1, #name - #suffix)
  end
  return name
end

local function token_for(ctx)
  local cfg = ctx.config or {}
  local token = lactssl.cfg.string(cfg, "connbyte_token", "")
  if token == "" then
    return nil, "connbyte token is required"
  end
  return token
end

local function request(ctx, path, payload)
  local token, tokenErr = token_for(ctx)
  if tokenErr then return nil, tokenErr end
  local options = {
    method = "POST",
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. token,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then
    options.json = payload
  end
  local res, err = lactssl.http.request(options)
  if err then return nil, err end
  if not res.ok then
    return nil, "connbyte " .. path .. " failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  local body = decode(res.body)
  if type(body) ~= "table" then
    return nil, "connbyte " .. path .. " returned an invalid response: " .. truncate(res.body)
  end
  if type(body.status) == "table" and tonumber(body.status.code) and tonumber(body.status.code) >= 400 then
    return nil, "connbyte " .. path .. " failed: " .. tostring(body.status.code) .. " "
      .. tostring(body.status.title or "") .. " " .. tostring(body.status.message or "")
  end
  return body
end

local function list_zones(ctx)
  local payload, err = request(ctx, "/ns/zone/list", nil)
  if err then return nil, err end
  local data = payload.data
  if type(data) ~= "table" then
    return nil, "connbyte zone list response has no data"
  end
  return data
end

local function find_zone(ctx, fqdn)
  local zones, err = list_zones(ctx)
  if err then return nil, err end
  for _, candidate in ipairs(candidates(fqdn)) do
    for _, item in ipairs(zones) do
      if type(item) == "table" and type(item.zone) == "table"
        and type(item.zone.zone) == "string"
        and string.lower(trim_dot(item.zone.zone)) == string.lower(candidate) then
        return item.zone
      end
    end
  end
  return nil, "connbyte: could not find zone for " .. trim_dot(fqdn)
end

local function list_records(ctx, zone_id)
  local payload, err = request(ctx, "/ns/record/list", { zoneId = zone_id })
  if err then return nil, err end
  local data = payload.data
  if type(data) ~= "table" then return {} end
  local records = {}
  for _, item in ipairs(data) do
    if type(item) == "table" and type(item.record) == "table" then
      records[#records + 1] = item.record
    end
  end
  return records
end

local function matching_records(records, fqdn, value)
  local out = {}
  for _, record in ipairs(records) do
    if string.upper(tostring(record.type or "")) == "TXT"
      and tostring(record.content or "") == value
      and string.lower(trim_dot(record.name)) == string.lower(trim_dot(fqdn)) then
      out[#out + 1] = record
    end
  end
  return out
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(ctx, challenge.fqdn)
  if zoneErr then return nil, zoneErr end
  local records, listErr = list_records(ctx, zone.id)
  if listErr then return nil, listErr end
  if #matching_records(records, challenge.fqdn, challenge.value) > 0 then
    return true
  end
  local payload, createErr = request(ctx, "/ns/record/create", {
    zoneId = zone.id,
    name = subdomain(challenge.fqdn, zone.zone),
    type = "TXT",
    content = challenge.value,
    ttl = 120,
    priority = 0,
    disabled = false,
  })
  if createErr then return nil, createErr end
  if type(payload.data) ~= "table" or payload.data.id == nil then
    return nil, "connbyte create record response has no record id"
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(ctx, challenge.fqdn)
  if zoneErr then return nil, zoneErr end
  local records, listErr = list_records(ctx, zone.id)
  if listErr then return nil, listErr end
  for _, record in ipairs(matching_records(records, challenge.fqdn, challenge.value)) do
    local _, deleteErr = request(ctx, "/ns/record/delete", {
      zoneId = zone.id,
      recordId = record.id,
    })
    if deleteErr then return nil, deleteErr end
  end
  return true
end

return plugin
