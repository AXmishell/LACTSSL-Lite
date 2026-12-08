-- lactssl-plugin-files: {"i18n.json":"cf9d866d33a639a99e6a89057eadf1977d5378adb8024e37cadf3cc9e419f954","plugin.json":"df2c78d044daef7314e079c9537f531c22c6b99ccb83be615ba370391d92943f"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "edgeone",
  name = "Tencent EdgeOne",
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
            key = "edgeone_secret_id",
            label = "",
            label_key = "meta.field.secret_id.label",
            type = "text",
          },
          {
            key = "edgeone_secret_key",
            label = "",
            label_key = "meta.field.secret_key.label",
            secret = true,
            type = "password",
          },
          {
            key = "edgeone_region",
            label = "",
            label_key = "meta.field.region.label",
            type = "text",
          },
          {
            key = "edgeone_session_token",
            label = "Session Token",
            secret = true,
            type = "password",
          },
          {
            key = "edgeone_zones_mapping",
            label = "Zones Mapping",
            type = "text",
          },
        },
        id = "edgeone",
        name = "Tencent EdgeOne",
      },
    },
  },
}

local endpoint = "https://teo.intl.tencentcloudapi.com"
local api_version = "2022-09-01"
local ttl = 60

local function unfqdn(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function tc3_call(secret_id, secret_key, token, endpoint, service, region, action, version, payload)
  local body = lactssl.json.encode(payload or lactssl.json.object({}))
  local host = string.match(endpoint, "^https?://([^/]+)")
  if not host then return nil, "invalid endpoint: " .. tostring(endpoint) end
  local timestamp = math.floor(lactssl.time.now())
  local date = lactssl.time.format_utc(timestamp, "20060102")
  local content_type = "application/json; charset=utf-8"
  local canonical_headers = "content-type:" .. content_type .. "\nhost:" .. host .. "\n"
  local signed_headers = "content-type;host"
  local canonical_request = "POST\n/\n\n" .. canonical_headers .. "\n" .. signed_headers .. "\n" .. lactssl.crypto.sha256(body)
  local scope = date .. "/" .. service .. "/tc3_request"
  local string_to_sign = "TC3-HMAC-SHA256\n" .. tostring(timestamp) .. "\n" .. scope .. "\n" .. lactssl.crypto.sha256(canonical_request)
  local k_date = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256("TC3" .. secret_key, date))
  local k_service = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(k_date, service))
  local k_signing = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(k_service, "tc3_request"))
  local signature = lactssl.crypto.hmac_sha256(k_signing, string_to_sign)
  local headers = {
    ["Content-Type"] = content_type,
    ["X-TC-Action"] = action,
    ["X-TC-Version"] = version,
    ["X-TC-Timestamp"] = tostring(timestamp),
    ["Authorization"] = "TC3-HMAC-SHA256 Credential=" .. secret_id .. "/" .. scope .. ", SignedHeaders=" .. signed_headers .. ", Signature=" .. signature,
  }
  if region and region ~= "" then headers["X-TC-Region"] = region end
  if token and token ~= "" then headers["X-TC-Token"] = token end
  local response, err = lactssl.http.request({
    method = "POST",
    url = string.gsub(endpoint, "/+$", "") .. "/",
    headers = headers,
    body = body,
    content_type = content_type,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local raw = tostring(response and response.body or "")
  local data, decode_err = lactssl.json.decode(raw)
  local envelope = type(data) == "table" and data.Response or nil
  if type(envelope) ~= "table" then
    return nil, "invalid JSON response: " .. lactssl.util.truncate_utf8(raw, 300)
  end
  if envelope.Error then
    return nil, tostring(envelope.Error.Code or "Error") .. ": " .. tostring(envelope.Error.Message or "")
  end
  if not response.ok then
    return nil, "HTTP " .. tostring(response.status) .. ": " .. lactssl.util.truncate_utf8(raw, 300)
  end
  return envelope
end

local function call(ctx, action, payload)
  local config = ctx.config or {}
  local secret_id = lactssl.cfg.string(config, "edgeone_secret_id", "")
  local secret_key = lactssl.cfg.string(config, "edgeone_secret_key", "")
  if secret_id == "" or secret_key == "" then
    return nil, "edgeone secret id and secret key are required"
  end

  local result, err = tc3_call(
    secret_id,
    secret_key,
    lactssl.cfg.string(config, "edgeone_session_token", ""),
    endpoint,
    "teo",
    lactssl.cfg.string(config, "edgeone_region", ""),
    action,
    api_version,
    payload
  )
  if err then return nil, "edgeone " .. action .. " failed: " .. tostring(err) end
  if type(result) ~= "table" then
    return nil, "edgeone " .. action .. " returned an invalid response"
  end
  return result
end

local function zone_mapping(ctx, name)
  local raw = lactssl.cfg.string(ctx.config or {}, "edgeone_zones_mapping", "")
  if raw == "" then return nil end
  local best_name, best_id
  for pair in string.gmatch(raw, "[^,;]+") do
    local key, value = string.match(pair, "^%s*([^=]+)%s*=%s*(.-)%s*$")
    if key and value and value ~= "" then
      local zone = string.lower(trim(key))
      zone = string.gsub(zone, "%.$", "")
      local suffix = "." .. zone
      if (name == zone or string.sub(name, -#suffix) == suffix)
        and (not best_name or #zone > #best_name) then
        best_name = zone
        best_id = value
      end
    end
  end
  if best_name then return best_name, best_id end
  return nil
end

local function list_zone(ctx, name)
  local mapped_name, mapped_id = zone_mapping(ctx, name)
  if mapped_name then return mapped_name, mapped_id end

  local offset = 0
  local best_name, best_id
  while true do
    local result, err = call(ctx, "DescribeZones", { Offset = offset, Limit = 100 })
    if not result then return nil, err end
    local zones = result.Zones
    if type(zones) ~= "table" then break end
    for _, zone in ipairs(zones) do
      local zone_name = string.lower(trim(zone.ZoneName))
      zone_name = string.gsub(zone_name, "%.$", "")
      local suffix = "." .. zone_name
      if zone_name ~= "" and (name == zone_name or string.sub(name, -#suffix) == suffix)
        and (not best_name or #zone_name > #best_name) then
        best_name = zone_name
        best_id = tostring(zone.ZoneId or "")
      end
    end
    local total = tonumber(result.TotalCount or 0) or 0
    offset = offset + #zones
    if #zones == 0 or offset >= total then break end
  end

  if not best_name then
    return nil, "edgeone could not find a hosted zone for " .. name
  end
  return best_name, best_id
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local name = string.lower(unfqdn(challenge.fqdn))

  local zone, zone_id = list_zone(ctx, name)
  if not zone or not zone_id or zone_id == "" then
    return nil, zone_id or ("edgeone could not resolve the hosted zone id for " .. name)
  end

  local result, err = call(ctx, "CreateDnsRecord", {
    ZoneId = zone_id,
    Name = name,
    Type = "TXT",
    Content = challenge.value,
    TTL = ttl,
  })
  if not result then return nil, err end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local name = string.lower(unfqdn(challenge.fqdn))

  local zone, zone_id = list_zone(ctx, name)
  if not zone or not zone_id or zone_id == "" then
    return nil, zone_id or ("edgeone could not resolve the hosted zone id for " .. name)
  end

  local result, err = call(ctx, "DescribeDnsRecords", {
    ZoneId = zone_id,
    Offset = 0,
    Limit = 1000,
    Match = "all",
    Filters = {
      { Name = "name", Values = { name } },
      { Name = "type", Values = { "TXT" } },
    },
  })
  if not result then return nil, err end

  local ids = {}
  local records = result.DnsRecords
  if type(records) == "table" then
    for _, record in ipairs(records) do
      local content = tostring(record.Content or "")
      content = string.gsub(content, '^"', ""):gsub('"$', "")
      if string.lower(tostring(record.Name or "")) == name and content == challenge.value
        and record.RecordId ~= nil then
        ids[#ids + 1] = tostring(record.RecordId)
      end
    end
  end
  if #ids == 0 then return true end

  local deleteResult, deleteErr = call(ctx, "DeleteDnsRecords", {
    ZoneId = zone_id,
    RecordIds = ids,
  })
  if not deleteResult then return nil, deleteErr end
  return true
end

return plugin
