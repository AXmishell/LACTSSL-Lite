-- lactssl-plugin-files: {"i18n.json":"5f8ecaec0a1119ca49b937a83cdeab16a408290c6861894e6fb2591ba1d3470b","plugin.json":"0865783cac8cdb1b1fcd7d5c7db20e67d0bc10d7b5684bd0e74946b1f38976ef"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "gehirn",
  name = "Gehirn",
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
            key = "gehirn_token_id",
            label = "Token ID",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "gehirn_token_secret",
            label = "Token secret",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "gehirn",
        name = "Gehirn",
      },
    },
  },
}

local BASE_URL = "https://api.gis.gehirn.jp/dns/v1"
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
    return nil, "gehirn " .. action .. " returned invalid JSON"
  end
  return data
end

local function credentials(ctx)
  local cfg = ctx.config or {}
  local tokenID = lactssl.cfg.string(cfg, "gehirn_token_id", "")
  local tokenSecret = lactssl.cfg.string(cfg, "gehirn_token_secret", "")
  if tokenID == "" or tokenSecret == "" then
    return nil, nil, "gehirn token id and token secret are required"
  end
  return tokenID, tokenSecret
end

local function request(ctx, method, path, payload)
  local tokenID, tokenSecret, err = credentials(ctx)
  if not tokenID then return nil, err end
  local options = {
    method = method,
    url = BASE_URL .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Basic " .. lactssl.encoding.base64_encode(tokenID .. ":" .. tokenSecret),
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
  local response, err = request(ctx, "GET", "/zones", nil)
  if err then return nil, err end
  if not response.ok then return nil, "gehirn list zones failed: " .. describe(response) end
  local data, decodeErr = decode(response, "list zones")
  if not data then return nil, decodeErr end
  local zones = data
  if type(data.zones) == "table" then zones = data.zones end
  if type(zones) ~= "table" then return nil, "gehirn list zones returned invalid data" end

  for _, candidate in ipairs(candidates(fqdn)) do
    for _, zone in ipairs(zones) do
      if type(zone) == "table" and lower(zone.name or "") == candidate then
        return zone
      end
    end
  end
  return nil, "gehirn could not find a zone for " .. lower(fqdn)
end

local function subdomain(fqdn, zoneName)
  local name = lower(fqdn)
  local zone = lower(zoneName)
  if name == zone then return "@" end
  local suffix = "." .. zone
  if string.sub(name, -#suffix) == suffix then
    return string.sub(name, 1, #name - #suffix)
  end
  return name
end

local function record_values(record)
  local out = {}
  if type(record) ~= "table" then return out end
  local records = record.records
  if type(records) == "table" then
    for _, item in ipairs(records) do
      if type(item) == "table" then
        out[#out + 1] = tostring(item.data or "")
      else
        out[#out + 1] = tostring(item)
      end
    end
  elseif record.data ~= nil then
    out[#out + 1] = tostring(record.data)
  end
  return out
end

local function records_of(data)
  if type(data) ~= "table" then return {} end
  local values = data
  if type(data.records) == "table" then values = data.records end
  if type(values) ~= "table" then return {} end
  local out = {}
  for _, record in ipairs(values) do
    if type(record) == "table" then out[#out + 1] = record end
  end
  return out
end

local function records_path(zone)
  return "/zones/" .. lactssl.encoding.url_path_escape(tostring(zone.id or ""))
    .. "/versions/" .. lactssl.encoding.url_path_escape(tostring(zone.current_version_id or ""))
    .. "/records"
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(ctx, challenge.fqdn)
  if not zone then return nil, zoneErr end
  local sub = subdomain(challenge.fqdn, zone.name)
  local path = records_path(zone)

  local response, err = request(ctx, "POST", path, {
    name = sub,
    type = "TXT",
    ttl = TTL,
    records = lactssl.json.array({ { data = challenge.value } }),
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "gehirn create record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(ctx, challenge.fqdn)
  if not zone then return nil, zoneErr end
  local sub = subdomain(challenge.fqdn, zone.name)
  local path = records_path(zone)

  local response, err = request(ctx, "GET", path, nil)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "gehirn list records failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list records")
  if not data then return nil, decodeErr end

  local matches = {}
  local fqdn = lower(challenge.fqdn)
  for _, record in ipairs(records_of(data)) do
    local recordName = lower(record.name or "")
    if string.upper(tostring(record.type or "")) == "TXT"
      and (recordName == sub or recordName == fqdn) then
      for _, value in ipairs(record_values(record)) do
        if value == challenge.value then
          matches[#matches + 1] = record
          break
        end
      end
    end
  end

  for _, record in ipairs(matches) do
    local recordID = tostring(record.id or "")
    if recordID ~= "" then
      local deleted, deleteErr = request(ctx, "DELETE", path .. "/" .. lactssl.encoding.url_path_escape(recordID), nil)
      if deleteErr then return nil, deleteErr end
      if deleted.status ~= 404 and not deleted.ok then
        return nil, "gehirn delete record failed: " .. describe(deleted)
      end
    end
  end
  return true
end

return plugin
