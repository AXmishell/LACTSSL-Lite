-- lactssl-plugin-files: {"i18n.json":"26b591e504e54aa343963968fb00142306c5c7962f1da94667a00fdbed075df9","plugin.json":"99ffcf29eee084045b40a7dfd030ddcdec03218b09e4601d85a3ccd546514c3b"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "loopia",
  name = "Loopia",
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
            key = "loopia_api_user",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "loopia_api_password",
            label = "",
            label_key = "meta.field.password.label",
            secret = true,
            type = "password",
          },
          {
            key = "loopia_api_url",
            label = "URL",
            type = "text",
          },
        },
        id = "loopia",
        name = "Loopia",
      },
    },
  },
}

local DEFAULT_BASE = "https://api.loopia.se/RPCSERV"
local TTL = 300

local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://dns.google/resolve",
  "https://cloudflare-dns.com/dns-query",
}

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return string.gsub(trim(value), "%.$", "")
end

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function xml_escape(text)
  text = string.gsub(tostring(text or ""), "&", "&amp;")
  text = string.gsub(text, "<", "&lt;")
  text = string.gsub(text, ">", "&gt;")
  text = string.gsub(text, '"', "&quot;")
  text = string.gsub(text, "'", "&apos;")
  return text
end

local function xml_unescape(text)
  text = string.gsub(text, "&lt;", "<")
  text = string.gsub(text, "&gt;", ">")
  text = string.gsub(text, "&quot;", '"')
  text = string.gsub(text, "&apos;", "'")
  text = string.gsub(text, "&amp;", "&")
  return text
end

local function param_string(value)
  return "<param><value><string>" .. xml_escape(value) .. "</string></value></param>"
end

local function param_int(value)
  local number = tonumber(value) or 0
  return "<param><value><int>" .. string.format("%.0f", number) .. "</int></value></param>"
end

local function param_struct(members)
  local parts = {}
  for _, member in ipairs(members) do
    local value
    if member.kind == "int" then
      value = "<value><int>" .. string.format("%.0f", tonumber(member.value) or 0) .. "</int></value>"
    else
      value = "<value><string>" .. xml_escape(member.value) .. "</string></value>"
    end
    parts[#parts + 1] = "<member><name>" .. xml_escape(member.name) .. "</name>" .. value .. "</member>"
  end
  return "<param><value><struct>" .. table.concat(parts) .. "</struct></value></param>"
end

local function parse_fault(body)
  if not string.find(body, "<fault>", 1, true) then return nil end
  local code = tonumber(string.match(body, "<int>%s*(%-?%d+)%s*</int>") or "")
  local message = xml_unescape(string.match(body, "<string>%s*(.-)%s*</string>") or "unknown error")
  return code or 0, message
end

local function rpc(base, params, timeout)
  local body = '<?xml version="1.0"?>'
    .. "<methodCall><methodName>" .. xml_escape(params.method) .. "</methodName>"
    .. "<params>" .. table.concat(params.args) .. "</params></methodCall>"

  local response, err = lactssl.http.request({
    method = "POST",
    url = base,
    headers = { ["Accept"] = "text/xml" },
    body = body,
    content_type = "text/xml",
    timeout_ms = timeout or 30000,
  })
  if err then return nil, err end
  if not response.ok then
    local text = lactssl.util.truncate_utf8(trim(response.body or ""), 300)
    return nil, "loopia RPC failed: HTTP " .. tostring(response.status) .. " " .. text
  end
  return response.body or ""
end

local function soa_name(data)
  for _, key in ipairs({ "Answer", "Authority" }) do
    local records = data[key]
    if type(records) == "table" then
      for _, record in ipairs(records) do
        if tonumber(record.type) == 6 and type(record.name) == "string" then
          return strip_dot(record.name)
        end
      end
    end
  end
  return nil
end

local function lookup_soa(name)
  for _, endpoint in ipairs(DOH_URLS) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = endpoint,
      query = { name = name, type = "SOA" },
      headers = { ["Accept"] = "application/dns-json" },
      timeout_ms = 8000,
    })
    if not err and response.ok then
      local data = lactssl.json.decode(response.body)
      if type(data) == "table" then
        local owner = soa_name(data)
        if owner then return owner end
      end
    end
  end
  return nil
end

local function find_zone(fqdn)
  local owner = lookup_soa(fqdn)
  if owner and (owner == fqdn or lactssl.util.has_suffix(fqdn, "." .. owner)) then return owner end

  local labels = labels_of(fqdn)
  for index = 2, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    owner = lookup_soa(candidate)
    if owner and (owner == candidate or lactssl.util.has_suffix(candidate, "." .. owner)) then
      return owner
    end
  end
  return nil, "could not determine zone for " .. fqdn
end

local function relative_name(fqdn, zone)
  if fqdn == zone then return "@" end
  return string.sub(fqdn, 1, #fqdn - #zone - 1)
end

local function parse_records(body)
  local records = {}
  for struct in string.gmatch(body, "<struct>(.-)</struct>") do
    local record = {}
    for name, kind, value in string.gmatch(struct,
      "<name>%s*([^<]-)%s*</name>%s*<value>%s*<(%a+)>%s*(.-)%s*</%2>") do
      name = trim(name)
      value = trim(value)
      if kind == "int" or kind == "i4" then
        record[name] = tonumber(value) or 0
      else
        record[name] = xml_unescape(value)
      end
    end
    if record.type or record.rdata or record.record_id then
      records[#records + 1] = record
    end
  end
  return records
end

local function get_records(base, user, password, zone, sub)
  local body, err = rpc(base, {
    method = "getZoneRecords",
    args = {
      param_string(user),
      param_string(password),
      param_string(zone),
      param_string(sub),
    },
  })
  if not body then return nil, err end

  local faultCode, faultMessage = parse_fault(body)
  if faultCode then
    return nil, "loopia getZoneRecords failed: (" .. tostring(faultCode) .. ") " .. faultMessage
  end

  return parse_records(body)
end

local function string_result(body, label)
  local faultCode, faultMessage = parse_fault(body)
  if faultCode then
    return nil, label .. ": (" .. tostring(faultCode) .. ") " .. faultMessage
  end
  local value = string.match(body, "<string>%s*(.-)%s*</string>")
  if value == nil then return nil, label .. ": unexpected response" end
  value = trim(xml_unescape(value))
  if value == "OK" then return true end
  if value == "AUTH_ERROR" then return nil, label .. ": authentication error" end
  return nil, label .. ": " .. value
end

local function config_of(ctx)
  local config = ctx.config or {}
  local user = lactssl.cfg.string(config, "loopia_api_user", "")
  local password = lactssl.cfg.string(config, "loopia_api_password", "")
  if user == "" or password == "" then
    return nil, nil, "loopia api_user and api_password are required"
  end
  local base = trim(lactssl.cfg.string(config, "loopia_api_url", ""))
  if base == "" then base = DEFAULT_BASE end
  return user, password, nil, base
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local user, password, configErr, base = config_of(ctx)
  if not user then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(fqdn)
  if not zone then return nil, zoneErr end

  local body, err = rpc(base, {
    method = "addZoneRecord",
    args = {
      param_string(user),
      param_string(password),
      param_string(zone),
      param_string(relative_name(fqdn, zone)),
      param_struct({
        { name = "type", kind = "string", value = "TXT" },
        { name = "ttl", kind = "int", value = TTL },
        { name = "priority", kind = "int", value = 0 },
        { name = "rdata", kind = "string", value = challenge.value },
        { name = "record_id", kind = "int", value = 0 },
      }),
    },
  })
  if not body then return nil, err end

  local ok, resultErr = string_result(body, "loopia addZoneRecord failed")
  if not ok then return nil, resultErr end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local user, password, configErr, base = config_of(ctx)
  if not user then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(fqdn)
  if not zone then return nil, zoneErr end
  local sub = relative_name(fqdn, zone)

  local records, err = get_records(base, user, password, zone, sub)
  if not records then
    if string.find(string.lower(tostring(err)), "auth", 1, true) then return nil, err end
    lactssl.log.debug("loopia: treating getZoneRecords failure as absent: " .. tostring(err))
    return true
  end

  local recordID
  for _, record in ipairs(records) do
    if record.type == "TXT" and record.rdata == challenge.value then
      recordID = record.record_id
      break
    end
  end

  if not recordID then
    lactssl.log.debug("loopia: no matching TXT record for " .. fqdn)
    return true
  end

  local body, removeErr = rpc(base, {
    method = "removeZoneRecord",
    args = {
      param_string(user),
      param_string(password),
      param_string(zone),
      param_string(sub),
      param_int(recordID),
    },
  })
  if not body then return nil, removeErr end

  local ok, resultErr = string_result(body, "loopia removeZoneRecord failed")
  if not ok then
    if string.find(string.lower(tostring(resultErr)), "auth", 1, true) then return nil, resultErr end
    lactssl.log.debug("loopia: removeZoneRecord reported: " .. tostring(resultErr))
    return true
  end

  local remaining, remainingErr = get_records(base, user, password, zone, sub)
  if remaining and #remaining == 0 then
    local subBody, subErr = rpc(base, {
      method = "removeSubdomain",
      args = {
        param_string(user),
        param_string(password),
        param_string(zone),
        param_string(sub),
      },
    })
    if subBody then
      local subOk, subResultErr = string_result(subBody, "loopia removeSubdomain failed")
      if not subOk and string.find(string.lower(tostring(subResultErr)), "auth", 1, true) then
        return nil, subResultErr
      end
    elseif subErr then
      lactssl.log.debug("loopia: removeSubdomain failed: " .. tostring(subErr))
    end
  elseif remainingErr then
    lactssl.log.debug("loopia: could not re-check records: " .. tostring(remainingErr))
  end

  return true
end

return plugin
