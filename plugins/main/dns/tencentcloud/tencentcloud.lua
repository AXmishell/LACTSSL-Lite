-- lactssl-plugin-files: {"i18n.json":"89dab949db244118a050877ee75c041670e98203862e937f69070ce75dbe1839","icon.svg":"afa84fe35a415d7b2db599ec3083287c77d003dec09932151b62a04507f3dc07","plugin.json":"980a360a870a5d069aa65728e5ad3778869217be4469f5cdb25c51b4c183553d"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "tencentcloud",
  name = "Tencent Cloud DNS",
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
            key = "secret_id",
            label = "",
            label_key = "meta.field.secret_id.label",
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
            default = "ap-guangzhou",
            key = "region",
            label = "",
            label_key = "meta.field.region.label",
            placeholder_key = "meta.field.region.placeholder",
            type = "text",
          },
        },
        id = "tencentcloud",
        name = "Tencent Cloud DNS",
      },
    },
  },
}

local endpoint = "https://dnspod.tencentcloudapi.com"
local api_version = "2021-03-23"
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

local function describe(response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return body
end

local function config_of(ctx)
  local cfg = (ctx and ctx.config) or {}
  return {
    secret_id = trim(lactssl.cfg.string(cfg, "secret_id", "")),
    secret_key = trim(lactssl.cfg.string(cfg, "secret_key", "")),
    region = trim(lactssl.cfg.string(cfg, "region", "ap-guangzhou")),
  }
end

local function validate(config)
  if config.secret_id == "" then return nil, "tencentcloud secret id is required" end
  if config.secret_key == "" then return nil, "tencentcloud secret key is required" end
  return true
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

local function call(config, action, payload)
  local result, err = tc3_call(
    config.secret_id,
    config.secret_key,
    nil,
    endpoint,
    "dnspod",
    config.region,
    action,
    api_version,
    payload
  )
  if err then return nil, "tencentcloud " .. action .. " failed: " .. tostring(err) end
  if result == nil then return {} end
  if type(result) ~= "table" then
    return nil, "tencentcloud " .. action .. " returned an invalid response"
  end
  return result
end

local function list_domains(config)
  local domains = {}
  local offset = 0
  for _ = 1, 50 do
    local result, err = call(config, "DescribeDomainList", { Offset = offset, Limit = 100 })
    if not result then return nil, err end
    local items = result.DomainList
    if type(items) ~= "table" then break end
    for _, item in ipairs(items) do
      if type(item) == "table" then domains[#domains + 1] = item end
    end
    local total = tonumber((result.DomainCountInfo or {}).AllTotal or 0) or 0
    offset = offset + #items
    if #items == 0 or offset >= total then break end
  end
  return domains
end

local function find_zone(config, fqdn)
  local domains, err = list_domains(config)
  if not domains then return nil, err end

  local best
  for _, item in ipairs(domains) do
    for _, raw in ipairs({ item.Name, item.Punycode }) do
      local zone = lower(raw)
      if zone ~= "" and (fqdn == zone or lactssl.util.has_suffix(fqdn, "." .. zone)) then
        if not best or #zone > #best.zone then
          best = { zone = zone, item = item }
        end
      end
    end
  end
  if not best then return nil, "tencentcloud could not find a hosted domain for " .. fqdn end
  return best.item, best.zone
end

local function record_name(fqdn, zone)
  if fqdn == zone then return "@" end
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

local function values_of(records)
  local out = {}
  if type(records) == "table" then
    for _, record in ipairs(records) do
      out[#out + 1] = record
    end
  end
  return out
end

local function list_records(config, zone, name, record_type)
  local records = {}
  local offset = 0
  for _ = 1, 20 do
    local result, err = call(config, "DescribeRecordList", {
      Domain = zone.Name,
      DomainId = zone.DomainId,
      SubDomain = name,
      RecordType = record_type,
      ErrorOnEmpty = "no",
      Offset = offset,
      Limit = 3000,
    })
    if not result then return nil, err end
    local items = values_of(result.RecordList)
    for _, item in ipairs(items) do records[#records + 1] = item end
    local total = tonumber((result.RecordCountInfo or {}).TotalCount or 0) or 0
    offset = offset + #items
    if #items == 0 or offset >= total then break end
  end
  return records
end

local function record_matches(record, name, value, record_type)
  local actualType = string.upper(tostring(record.Type or record.RecordType or "TXT"))
  if actualType ~= record_type then return false end
  local host = strip_dot(tostring(record.Name or ""))
  if host ~= name then return false end
  local actualValue = tostring(record.Value or record.Content or "")
  if record_type == "CNAME" then
    return lower(actualValue) == lower(value)
  end
  return unquote(actualValue) == value
end

local function is_not_found(err)
  local text = string.lower(tostring(err or ""))
  return string.find(text, "resourcenotfound", 1, true) ~= nil
    or string.find(text, "nodataofrecord", 1, true) ~= nil
    or string.find(text, "record not exist", 1, true) ~= nil
end

function plugin.present(ctx)
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local recordType = string.upper(challenge.type or "TXT")
  local zone, zoneName = find_zone(config, fqdn)
  if not zone then return nil, zoneName end

  local name, nameErr = record_name(fqdn, zoneName)
  if not name then return nil, "tencentcloud: " .. nameErr end

  local records, listErr = list_records(config, zone, name, recordType)
  if not records then return nil, listErr end
  for _, record in ipairs(records) do
    if record_matches(record, name, challenge.value, recordType) then return true end
  end

  local result, err = call(config, "CreateRecord", {
    Domain = zone.Name,
    DomainId = zone.DomainId,
    SubDomain = name,
    RecordType = recordType,
    RecordLine = "默认",
    Value = challenge.value,
    TTL = ttl,
  })
  if not result then return nil, err end
  return true
end

function plugin.cleanup(ctx)
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local recordType = string.upper(challenge.type or "TXT")
  local zone, zoneName = find_zone(config, fqdn)
  if not zone then
    if zoneName and string.find(string.lower(tostring(zoneName)), "could not find", 1, true) then
      lactssl.log.debug("tencentcloud: hosted domain already absent for " .. fqdn)
      return true
    end
    return nil, zoneName
  end

  local name, nameErr = record_name(fqdn, zoneName)
  if not name then return nil, "tencentcloud: " .. nameErr end

  local records, listErr = list_records(config, zone, name, recordType)
  if not records then return nil, listErr end

  local removed = 0
  for _, record in ipairs(records) do
    if record.RecordId ~= nil and record_matches(record, name, challenge.value, recordType) then
      local result, err = call(config, "DeleteRecord", {
        Domain = zone.Name,
        DomainId = zone.DomainId,
        RecordId = record.RecordId,
      })
      if not result then
        if not is_not_found(err) then return nil, err end
      end
      removed = removed + 1
    end
  end

  if removed == 0 then
    lactssl.log.debug("tencentcloud: no matching " .. recordType .. " record for " .. fqdn)
  end
  return true
end

return plugin
