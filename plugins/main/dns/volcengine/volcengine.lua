-- lactssl-plugin-files: {"i18n.json":"e32bcd543e79c5a7ea1c9bbc5aa033541f2a546fd3e9ad6c67c6d0cced79cb3d","plugin.json":"21bfdadf125fb777ae6cf0f2a4c5fcf39c52fd6b9f962c3a299e66c3c26c6671"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "volcengine",
  name = "Volcano Engine/火山引擎",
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
            key = "access_key",
            label = "",
            label_key = "meta.field.access_key.label",
            required = true,
            type = "text",
          },
          {
            key = "secret_key",
            label = "",
            label_key = "meta.field.secret_key.label",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "region",
            label = "",
            label_key = "meta.field.region.label",
            placeholder_key = "meta.field.region.placeholder.volcengine",
            type = "text",
          },
          {
            help_key = "meta.field.api_host.help",
            key = "api_host",
            label = "",
            label_key = "meta.field.api_host.label",
            placeholder_key = "meta.field.api_host.placeholder",
            type = "text",
          },
          {
            default = "https",
            key = "api_scheme",
            label = "",
            label_key = "meta.field.api_scheme.label",
            options = {
              {
                label = "https",
                value = "https",
              },
              {
                label = "http",
                value = "http",
              },
            },
            type = "select",
          },
        },
        id = "volcengine",
        name = "Volcano Engine/火山引擎",
      },
    },
  },
}

local api_version = "2018-08-01"
local service = "dns"
local ttl = 600

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function lower(value)
  return string.lower(strip_dot(value))
end

local function config_of(ctx)
  local cfg = (ctx and ctx.config) or {}
  local region = trim(lactssl.cfg.string(cfg, "region", "cn-beijing"))
  if region == "" then region = "cn-beijing" end
  local host = trim(lactssl.cfg.string(cfg, "api_host", "open.volcengineapi.com"))
  if host == "" then host = "open.volcengineapi.com" end
  local scheme = trim(lactssl.cfg.string(cfg, "api_scheme", "https"))
  if scheme ~= "http" then scheme = "https" end
  return {
    access_key = trim(lactssl.cfg.string(cfg, "access_key", "")),
    secret_key = trim(lactssl.cfg.string(cfg, "secret_key", "")),
    region = region,
    host = host,
    scheme = scheme,
  }
end

local function validate(config)
  if config.access_key == "" then return nil, "volcengine access key is required" end
  if config.secret_key == "" then return nil, "volcengine secret key is required" end
  return true
end

local function encode_query(params)
  local strings = {}
  for key, value in pairs(params) do strings[key] = tostring(value) end
  return (string.gsub(lactssl.encoding.form_encode(strings), "%+", "%%20"))
end

local function hmac(key, message)
  return lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(key, message))
end

local function sign_headers(config, method, query_string, body)
  local now = lactssl.time.now()
  local x_date = lactssl.time.format_utc(now, "20060102T150405Z")
  local short_date = string.sub(x_date, 1, 8)

  local canonical_headers = "content-type:application/json\n"
    .. "host:" .. config.host .. "\n"
    .. "x-date:" .. x_date .. "\n"
  local signed_headers = "content-type;host;x-date"
  local body_hash = lactssl.crypto.sha256(body or "")

  local canonical_request = method .. "\n/\n" .. query_string .. "\n"
    .. canonical_headers .. "\n" .. signed_headers .. "\n" .. body_hash
  local scope = short_date .. "/" .. config.region .. "/" .. service .. "/request"
  local string_to_sign = "HMAC-SHA256\n" .. x_date .. "\n" .. scope
    .. "\n" .. lactssl.crypto.sha256(canonical_request)

  local k_date = hmac(config.secret_key, short_date)
  local k_region = hmac(k_date, config.region)
  local k_service = hmac(k_region, service)
  local k_signing = hmac(k_service, "request")
  local signature = lactssl.crypto.hmac_sha256(k_signing, string_to_sign)

  return {
    ["Content-Type"] = "application/json",
    ["X-Date"] = x_date,
    ["X-Content-Sha256"] = body_hash,
    ["Authorization"] = "HMAC-SHA256 Credential=" .. config.access_key .. "/" .. scope
      .. ", SignedHeaders=" .. signed_headers .. ", Signature=" .. signature,
  }
end

local function api_call(config, action, method, params, payload)
  local query = { Action = action, Version = api_version }
  for key, value in pairs(params or {}) do query[key] = tostring(value) end

  local body = ""
  if method == "POST" then body = lactssl.json.encode(payload or {}) end

  local response, err = lactssl.http.request({
    method = method,
    url = config.scheme .. "://" .. config.host .. "/",
    query = query,
    headers = sign_headers(config, method, encode_query(query), body),
    body = body,
    content_type = "application/json",
    timeout_ms = 30000,
  })
  if err then return nil, err end

  local data, decodeErr = lactssl.json.decode(response.body or "")
  if decodeErr or type(data) ~= "table" then
    return nil, "volcengine " .. action .. " returned invalid JSON: HTTP "
      .. tostring(response.status) .. " " .. lactssl.util.truncate_utf8(trim(response.body), 300)
  end

  local meta = data.ResponseMetadata or {}
  local api_error = meta.Error
  if type(api_error) == "table" and trim(api_error.Code) ~= "" then
    return nil, "volcengine " .. action .. " failed: " .. tostring(api_error.Code)
      .. ": " .. tostring(api_error.Message)
  end
  if not response.ok then
    return nil, "volcengine " .. action .. " failed: HTTP " .. tostring(response.status)
      .. " " .. lactssl.util.truncate_utf8(trim(response.body), 300)
  end

  return data.Result or {}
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

local function find_zone(config, fqdn)
  for _, candidate in ipairs(candidates(fqdn)) do
    local result, err = api_call(config, "ListZones", "GET", { Key = candidate, SearchMode = "exact" })
    if not result then return nil, nil, err end
    local total = tonumber(result.Total or 0) or 0
    local zones = result.Zones
    if total > 1 then
      return nil, nil, "volcengine found multiple zones for " .. candidate
    end
    if total > 0 and type(zones) == "table" and type(zones[1]) == "table" then
      local zone = zones[1]
      local zone_name = lower(zone.ZoneName or "")
      if zone_name ~= "" and zone.ZID ~= nil then
        return { zid = zone.ZID, name = zone_name }, zone_name, nil
      end
    end
  end
  return nil, nil, "volcengine could not find a hosted zone for " .. fqdn
end

local function subdomain(fqdn, zone)
  if fqdn == zone then
    return nil, "no subdomain because the domain and the zone are identical: " .. fqdn
  end
  local suffix = "." .. zone
  if not lactssl.util.has_suffix(fqdn, suffix) then
    return nil, fqdn .. " is not a subdomain of " .. zone
  end
  return string.sub(fqdn, 1, #fqdn - #suffix)
end

local function unquote(value)
  local text = trim(value)
  return (string.gsub(text, '^"(.*)"$', "%1"))
end

local function list_txt_records(config, zone)
  local records = {}
  local page = 1
  for _ = 1, 20 do
    local result, err = api_call(config, "ListRecords", "GET", {
      ZID = tostring(zone.zid),
      Type = "TXT",
      PageNumber = tostring(page),
      PageSize = "500",
    })
    if not result then return nil, err end
    local items = result.Records
    if type(items) ~= "table" then break end
    for _, item in ipairs(items) do
      if type(item) == "table" then records[#records + 1] = item end
    end
    local total = tonumber(result.TotalCount or 0) or 0
    if #items == 0 or #records >= total then break end
    page = page + 1
  end
  return records
end

local function record_matches(record, fqdn, zone, name, value)
  if string.upper(tostring(record.Type or "TXT")) ~= "TXT" then return false end
  local owner = lower(record.FQDN or "")
  local host = lower(record.Host or "")
  local matches_name = owner == fqdn or host == fqdn or host == name
    or (owner ~= "" and owner == name .. "." .. zone)
  if not matches_name then return false end
  return unquote(record.Value or "") == value
end

local function is_missing(err)
  local text = string.lower(tostring(err or ""))
  return string.find(text, "recordnotfound", 1, true) ~= nil
    or string.find(text, "not found", 1, true) ~= nil
    or string.find(text, "notexist", 1, true) ~= nil
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone, zoneName, zoneErr = find_zone(config, fqdn)
  if not zone then return nil, zoneErr end

  local name, nameErr = subdomain(fqdn, zoneName)
  if not name then return nil, "volcengine: " .. nameErr end

  local records, listErr = list_txt_records(config, zone)
  if not records then return nil, listErr end
  for _, record in ipairs(records) do
    if record_matches(record, fqdn, zoneName, name, challenge.value) then return true end
  end

  local _, err = api_call(config, "CreateRecord", "POST", {}, {
    Host = name,
    TTL = ttl,
    Type = "TXT",
    Value = challenge.value,
    ZID = tonumber(zone.zid) or zone.zid,
  })
  if err then return nil, err end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone, zoneName, zoneErr = find_zone(config, fqdn)
  if not zone then
    if zoneErr and string.find(string.lower(zoneErr), "could not find", 1, true) then
      lactssl.log.debug("volcengine: DNS zone already absent for " .. fqdn)
      return true
    end
    return nil, zoneErr
  end

  local name, nameErr = subdomain(fqdn, zoneName)
  if not name then return nil, "volcengine: " .. nameErr end

  local records, listErr = list_txt_records(config, zone)
  if not records then return nil, listErr end

  local removed = 0
  for _, record in ipairs(records) do
    if record.RecordID ~= nil and record_matches(record, fqdn, zoneName, name, challenge.value) then
      local _, err = api_call(config, "DeleteRecord", "POST", {}, {
        RecordID = record.RecordID,
      })
      if err and not is_missing(err) then return nil, err end
      removed = removed + 1
    end
  end

  if removed == 0 then
    lactssl.log.debug("volcengine: no matching TXT record for " .. fqdn)
  end
  return true
end

return plugin
