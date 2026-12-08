-- lactssl-plugin-files: {"i18n.json":"eee0644ad451622e3134653718cfaa1741afe550e20d0cba5a9264b3ede9d80a","icon.svg":"bcb9eb31504ab524f9830f882ab6f6ef377da07631dc022521b1b443c05c398a","plugin.json":"442906eed3185e33915765a2713851ef629b870d1194339f33e3121d4e89da22"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "dnspod",
  name = "DNSPod",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "dns.provider", version = "1", methods = { "present", "cleanup" } },
    { name = "dns.records", version = "1", methods = { "present", "cleanup" } },
  },
  permissions = { "dns:write", "network:http", "network:https" },
  metadata = {
    providers = {
      {
        id = "dnspod",
        name = "DNSPod",
        fields = {
          {
            key = "api_id",
            label = "",
            label_key = "meta.field.token_id.label",
            placeholder = "123456",
            required = true,
            type = "text",
          },
          {
            key = "api_token",
            label = "",
            label_key = "meta.field.token.label",
            placeholder = "abcdefg...",
            required = true,
            secret = true,
            type = "password",
          },
        },
      },
    },
  },
}

local endpoint = "https://dnsapi.cn/"
local ttl = 600
local record_line = "默认"

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function lower(value)
  return string.lower(strip_dot(value))
end

local function as_list(value)
  if type(value) ~= "table" then return {} end
  if value[1] ~= nil then return value end
  if next(value) == nil then return {} end
  return { value }
end

local function unquote(value)
  local text = trim(value)
  return (string.gsub(text, '^"(.*)"$', "%1"))
end

local function same_record_value(record_type, actual, expected)
  if string.upper(record_type) == "CNAME" then
    return lower(actual) == lower(expected)
  end
  return unquote(actual) == trim(expected)
end

local function describe(response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return body
end

local function config_of(ctx)
  local cfg = (ctx and ctx.config) or {}
  local api_id = trim(lactssl.cfg.string(cfg, "api_id", ""))
  local api_token = trim(lactssl.cfg.string(cfg, "api_token", ""))
  -- 兼容旧版合并填写的 api_key（ID,Token）。
  if api_id == "" and api_token == "" then
    local legacy = trim(lactssl.cfg.string(cfg, "api_key", ""))
    local id, token = string.match(legacy, "^([^,]+),(.+)$")
    if id and token then
      api_id = trim(id)
      api_token = trim(token)
    end
  end
  return {
    api_id = api_id,
    api_token = api_token,
  }
end

local function validate(config)
  if config.api_id == "" then return nil, "dnspod token id is required" end
  if config.api_token == "" then return nil, "dnspod api token is required" end
  return true
end

local function call(config, action, params)
  local form = {
    login_token = config.api_id .. "," .. config.api_token,
    format = "json",
    lang = "cn",
    error_on_empty = "no",
  }
  for key, value in pairs(params or {}) do
    if value ~= nil and tostring(value) ~= "" then
      form[key] = tostring(value)
    end
  end

  local response, err = lactssl.http.request({
    method = "POST",
    url = endpoint .. action,
    form = form,
    timeout_ms = 30000,
  })
  if err then return nil, err end

  local raw = tostring(response and response.body or "")
  local data, decode_err = lactssl.json.decode(raw)
  if decode_err or type(data) ~= "table" then
    return nil, "invalid JSON response: " .. lactssl.util.truncate_utf8(raw, 300)
  end

  local status = data.status
  local code = ""
  local message = ""
  if type(status) == "table" then
    code = trim(status.code)
    message = trim(status.message)
  end
  if code ~= "1" then
    if message == "" then
      return nil, "HTTP " .. tostring(response and response.status or 0) ..
        ": " .. lactssl.util.truncate_utf8(raw, 300)
    end
    return nil, message .. " (code " .. code .. ")"
  end
  if response and not response.ok then
    return nil, "HTTP " .. tostring(response.status) .. ": " ..
      lactssl.util.truncate_utf8(raw, 300)
  end
  return data
end

local function list_domains(config)
  local domains = {}
  local offset = 0
  local size = 3000
  for _ = 1, 50 do
    local data, err = call(config, "Domain.List", {
      type = "all",
      offset = offset,
      length = size,
    })
    if not data then return nil, err end

    local items = as_list(data.domains)
    for _, item in ipairs(items) do
      if type(item) == "table" then domains[#domains + 1] = item end
    end

    local total = 0
    if type(data.info) == "table" then
      total = tonumber(data.info.domain_total or data.info.all_total or 0) or 0
    end
    offset = offset + #items
    if #items == 0 or #items < size or (total > 0 and offset >= total) then break end
  end
  return domains
end

local function find_zone(config, fqdn)
  local domains, err = list_domains(config)
  if not domains then return nil, err end

  local best
  for _, item in ipairs(domains) do
    local id = trim(item.id or item.domain_id or "")
    for _, raw in ipairs({ item.name, item.punycode }) do
      local zone = lower(raw)
      if id ~= "" and zone ~= "" and (fqdn == zone or lactssl.util.has_suffix(fqdn, "." .. zone)) then
        if not best or #zone > #best.zone then
          best = { id = id, zone = zone }
        end
      end
    end
  end
  if not best then
    return nil, "dnspod could not find a hosted domain for " .. fqdn
  end
  return best
end

local function record_name(fqdn, zone)
  if fqdn == zone then return "@" end
  local suffix = "." .. zone
  if lactssl.util.has_suffix(fqdn, suffix) then
    return string.sub(fqdn, 1, #fqdn - #suffix)
  end
  return nil
end

local function list_records(config, zone, name, record_type)
  local records = {}
  local offset = 0
  local size = 3000
  for _ = 1, 20 do
    local data, err = call(config, "Record.List", {
      domain_id = zone.id,
      sub_domain = name,
      record_type = record_type,
      offset = offset,
      length = size,
    })
    if not data then return nil, err end

    local items = as_list(data.records)
    for _, item in ipairs(items) do
      if type(item) == "table" then records[#records + 1] = item end
    end

    local total = 0
    if type(data.info) == "table" then
      total = tonumber(data.info.record_total or data.info.records_num or 0) or 0
    end
    offset = offset + #items
    if #items == 0 or #items < size or (total > 0 and offset >= total) then break end
  end
  return records
end

local function record_matches(record, name, value, record_type)
  if string.upper(trim(record.type)) ~= record_type then return false end
  if strip_dot(record.name) ~= name then return false end
  return same_record_value(record_type, record.value, value)
end

local function is_not_found(err)
  local text = string.lower(tostring(err or ""))
  return string.find(text, "不存在", 1, true) ~= nil
    or string.find(text, "记录已被删除", 1, true) ~= nil
    or string.find(text, "not exist", 1, true) ~= nil
    or string.find(text, "not found", 1, true) ~= nil
end

function plugin.present(ctx)
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local recordType = string.upper(challenge.type or "TXT")
  local zone, zoneErr = find_zone(config, fqdn)
  if not zone then return nil, zoneErr end

  local name = record_name(fqdn, zone.zone)
  if not name then
    return nil, "dnspod could not extract a record name for " .. fqdn
  end

  local records, listErr = list_records(config, zone, name, recordType)
  if not records then return nil, listErr end
  for _, record in ipairs(records) do
    if record_matches(record, name, challenge.value, recordType) then
      return true
    end
  end

  local _, createErr = call(config, "Record.Create", {
    domain_id = zone.id,
    sub_domain = name,
    record_type = recordType,
    record_line = record_line,
    value = challenge.value,
    ttl = ttl,
  })
  if createErr then return nil, createErr end
  return true
end

function plugin.cleanup(ctx)
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local recordType = string.upper(challenge.type or "TXT")
  local zone, zoneErr = find_zone(config, fqdn)
  if not zone then
    if zoneErr and string.find(string.lower(tostring(zoneErr)), "could not find a hosted domain", 1, true) then
      lactssl.log.debug("dnspod: hosted domain already absent for " .. fqdn)
      return true
    end
    return nil, zoneErr
  end

  local name = record_name(fqdn, zone.zone)
  if not name then
    return nil, "dnspod could not extract a record name for " .. fqdn
  end

  local records, listErr = list_records(config, zone, name, recordType)
  if not records then return nil, listErr end

  local removed = 0
  for _, record in ipairs(records) do
    local id = trim(record.id)
    if id ~= "" and record_matches(record, name, challenge.value, recordType) then
      local _, removeErr = call(config, "Record.Remove", {
        domain_id = zone.id,
        record_id = id,
      })
      if removeErr then
        if not is_not_found(removeErr) then return nil, removeErr end
      else
        removed = removed + 1
      end
    end
  end

  if removed == 0 then
    lactssl.log.debug("dnspod: no matching " .. recordType .. " record for " .. fqdn)
  end
  return true
end

return plugin
