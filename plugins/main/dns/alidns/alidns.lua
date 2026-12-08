-- lactssl-plugin-files: {"i18n.json":"1b763efa2182d465f5cc2ecaba03620c95d5507b41826330f610406803806998","icon.svg":"cb21fc53f968aa327c69a21965684e3d82f87a183683611d20743ff233e3930d","plugin.json":"1fc961bc542db78f68057ea309a225961f41e3894029d7ea64568815daf0a3cd"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "alidns",
  name = "Alibaba Cloud DNS",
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
            key = "access_key_id",
            label = "",
            label_key = "meta.field.access_key_id.label",
            placeholder_key = "meta.field.access_key_id.placeholder",
            required = true,
            type = "text",
          },
          {
            key = "access_key_secret",
            label = "",
            label_key = "meta.field.access_key_secret.label",
            required = true,
            secret = true,
            type = "password",
          },
          {
            default = "cn-hangzhou",
            key = "region_id",
            label = "",
            label_key = "meta.field.region_id.label",
            placeholder_key = "meta.field.region_id.placeholder",
            type = "text",
          },
        },
        id = "alidns",
        name = "Alibaba Cloud DNS",
      },
    },
  },
}

local endpoint = "https://alidns.aliyuncs.com"
local api_version = "2015-01-09"
local ttl = 600

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function unfqdn(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function lower(value)
  return string.lower(unfqdn(value))
end

local function as_list(value)
  if type(value) ~= "table" then return {} end
  if value[1] ~= nil then return value end
  if next(value) == nil then return {} end
  return { value }
end

local function describe_error(err)
  local text = trim(err or "")
  if text == "" then return "unknown error" end
  return lactssl.util.truncate_utf8(text, 300)
end

local function same_value(actual, expected)
  actual = tostring(actual or "")
  return actual == expected or actual == '"' .. expected .. '"'
end

local function same_record_value(record_type, actual, expected)
  if string.upper(record_type) == "CNAME" then
    return lower(actual) == lower(expected)
  end
  return same_value(actual, expected)
end

local function aliyun_call(access_key, secret, endpoint, action, version, params)
  local function escape(value)
    return lactssl.encoding.rfc3986_encode(tostring(value), true)
  end
  local values = {
    AccessKeyId = access_key,
    Action = action,
    Format = "JSON",
    SignatureMethod = "HMAC-SHA1",
    SignatureNonce = lactssl.crypto.random_hex(16),
    SignatureVersion = "1.0",
    Timestamp = lactssl.time.format_utc(lactssl.time.now(), "2006-01-02T15:04:05Z"),
    Version = version,
  }
  for key, value in pairs(params or {}) do
    if value ~= nil and tostring(value) ~= "" then
      values[key] = tostring(value)
    end
  end
  local keys = {}
  for key in pairs(values) do keys[#keys + 1] = key end
  table.sort(keys)
  local parts = {}
  for _, key in ipairs(keys) do
    parts[#parts + 1] = escape(key) .. "=" .. escape(values[key])
  end
  local canonical = table.concat(parts, "&")
  local signature = lactssl.crypto.hmac_sha1_base64(secret .. "&", "GET&%2F&" .. escape(canonical))
  local url = string.gsub(endpoint, "/+$", "") .. "/?" .. canonical .. "&Signature=" .. escape(signature)
  local response, err = lactssl.http.request({
    method = "GET",
    url = url,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local body = tostring(response and response.body or "")
  local data, decode_err = lactssl.json.decode(body)
  if decode_err or type(data) ~= "table" then
    return nil, "invalid JSON response: " .. lactssl.util.truncate_utf8(body, 300)
  end
  if data.Code and data.Message then
    return nil, tostring(data.Code) .. ": " .. tostring(data.Message)
  end
  if not response.ok then
    return nil, "HTTP " .. tostring(response.status) .. ": " .. lactssl.util.truncate_utf8(body, 300)
  end
  return data
end

local function call(ctx, action, params)
  local config = ctx.config or {}
  local access_key = trim(lactssl.cfg.string(config, "access_key_id", ""))
  local secret = trim(lactssl.cfg.string(config, "access_key_secret", ""))
  if access_key == "" or secret == "" then
    return nil, "alidns access_key_id and access_key_secret are required"
  end
  local data, err = aliyun_call(access_key, secret, endpoint, action, api_version, params or {})
  if err then return nil, "alidns " .. action .. " failed: " .. describe_error(err) end
  if type(data) ~= "table" then
    return nil, "alidns " .. action .. " returned an invalid response"
  end
  return data
end

local function list_domains(ctx)
  local page = 1
  local page_size = 100
  local domains = {}
  while true do
    local result, err = call(ctx, "DescribeDomains", {
      PageNumber = tostring(page),
      PageSize = tostring(page_size),
    })
    if not result then return nil, err end

    local body = result.Domains
    local items = type(body) == "table" and body.Domain or nil
    for _, item in ipairs(as_list(items)) do
      if type(item) == "table" then
        domains[#domains + 1] = {
          name = lower(item.DomainName),
          punycode = lower(item.PunyCode),
          id = trim(item.DomainId or ""),
        }
      end
    end

    local total = tonumber(result.TotalCount or 0) or 0
    local current = tonumber(result.PageNumber or page) or page
    local size = tonumber(result.PageSize or page_size) or page_size
    if #as_list(items) == 0 or current * size >= total then break end
    page = page + 1
  end
  return domains
end

local function find_zone(ctx, fqdn)
  local domains, err = list_domains(ctx)
  if not domains then return nil, err end
  local best
  for _, domain in ipairs(domains) do
    for _, candidate in ipairs({ domain.name, domain.punycode }) do
      if candidate ~= "" and (fqdn == candidate or lactssl.util.has_suffix(fqdn, "." .. candidate)) then
        if not best or #candidate > #best.ascii then
          best = { name = domain.name, ascii = candidate }
        end
      end
    end
  end
  if not best then
    return nil, "alidns could not find a hosted domain for " .. fqdn
  end
  return best.name, best.ascii
end

local function record_name(fqdn, zone)
  if fqdn == zone then return "@" end
  local suffix = "." .. zone
  if lactssl.util.has_suffix(fqdn, suffix) then
    return string.sub(fqdn, 1, #fqdn - #suffix)
  end
  return nil
end

local function list_records(ctx, zone, rr)
  local page = 1
  local page_size = 500
  local records = {}
  while true do
    local result, err = call(ctx, "DescribeDomainRecords", {
      DomainName = zone,
      PageNumber = tostring(page),
      PageSize = tostring(page_size),
    })
    if not result then return nil, err end

    local body = result.DomainRecords
    local items = type(body) == "table" and body.Record or nil
    for _, item in ipairs(as_list(items)) do
      if type(item) == "table" then
        records[#records + 1] = item
      end
    end

    local total = tonumber(result.TotalCount or 0) or 0
    local current = tonumber(result.PageNumber or page) or page
    local size = tonumber(result.PageSize or page_size) or page_size
    if #as_list(items) == 0 or current * size >= total then break end
    page = page + 1
  end
  return records
end

function plugin.present(ctx)
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local recordType = string.upper(challenge.type or "TXT")
  local zone, ascii_zone = find_zone(ctx, fqdn)
  if not zone then return nil, ascii_zone end
  local rr = record_name(fqdn, ascii_zone)
  if not rr then
    return nil, "alidns could not extract a record name for " .. fqdn
  end

  local records, listErr = list_records(ctx, zone, rr)
  if not records then return nil, listErr end
  for _, record in ipairs(records) do
    if trim(record.RR) == rr and string.upper(trim(record.Type or "")) == recordType
      and same_record_value(recordType, record.Value, challenge.value) then
      return true
    end
  end

  local _, err = call(ctx, "AddDomainRecord", {
    DomainName = zone,
    RR = rr,
    Type = recordType,
    Value = challenge.value,
    TTL = tostring(ttl),
  })
  if err then return nil, err end
  return true
end

function plugin.cleanup(ctx)
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local recordType = string.upper(challenge.type or "TXT")
  local zone, ascii_zone = find_zone(ctx, fqdn)
  if not zone then return nil, ascii_zone end
  local rr = record_name(fqdn, ascii_zone)
  if not rr then
    return nil, "alidns could not extract a record name for " .. fqdn
  end

  local records, listErr = list_records(ctx, zone, rr)
  if not records then return nil, listErr end

  for _, record in ipairs(records) do
    if trim(record.RR) == rr and string.upper(trim(record.Type or "")) == recordType
      and same_record_value(recordType, record.Value, challenge.value) then
      local id = trim(record.RecordId or "")
      if id ~= "" then
        local _, err = call(ctx, "DeleteDomainRecord", { RecordId = id })
        if err then
          local lowered = string.lower(tostring(err))
          if not string.find(lowered, "notexist", 1, true)
            and not string.find(lowered, "not found", 1, true)
            and not string.find(lowered, "invalidrecord", 1, true) then
            return nil, err
          end
        end
      end
    end
  end
  return true
end

return plugin
