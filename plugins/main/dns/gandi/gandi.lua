-- lactssl-plugin-files: {"i18n.json":"462fa7a9b5223ea460805e8393586eda22ac5f9ec9f884f5e7de549e8381639e","icon.svg":"bcf5a193aeb9553b1ccad06f08614ae20feecf7441811d46e98440ee8f3f8a11","plugin.json":"7558e43b571fc2491b6f66599fa4b735d205370d9722737e1238ff81369b323d"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "gandi",
  name = "Gandi",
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
            key = "api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "gandi",
        name = "Gandi",
      },
    },
  },
}

local BASE = "https://rpc.gandi.net/xmlrpc/"
local TTL = 300
local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://dns.google/resolve",
  "https://cloudflare-dns.com/dns-query",
}

local function trim(value) return lactssl.util.trim(tostring(value or "")) end
local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end
local function lower(value) return string.lower(tostring(value or "")) end

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function suffix_ok(zone, fqdn)
  return zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone)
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
  for _, url in ipairs(DOH_URLS) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = url,
      query = { name = name, type = "SOA" },
      headers = { ["Accept"] = "application/dns-json" },
      timeout_ms = 8000,
    })
    if not err and response.ok then
      local data = lactssl.json.decode(response.body)
      if type(data) == "table" then
        local owner = soa_name(data)
        if owner and owner ~= "" then return owner end
      end
    end
  end
  return nil
end

local function find_zone(fqdn)
  local name = strip_dot(fqdn)
  local owner = lookup_soa(name)
  if owner and suffix_ok(owner, name) then return owner end
  local labels = labels_of(name)
  for index = 2, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    owner = lookup_soa(candidate)
    if owner and suffix_ok(owner, candidate) then return owner end
  end
  if #labels >= 2 then
    return table.concat(labels, ".", #labels - 1, #labels)
  end
  return nil, "gandi: could not determine DNS zone for " .. name
end

local function relative_name(fqdn, zone)
  local name = strip_dot(fqdn)
  if name == zone then return "@" end
  if lactssl.util.has_suffix(name, "." .. zone) then
    return string.sub(name, 1, #name - #zone - 1)
  end
  return name
end

local function xml_escape(value)
  local text = tostring(value or "")
  text = string.gsub(text, "&", "&amp;")
  text = string.gsub(text, "<", "&lt;")
  text = string.gsub(text, ">", "&gt;")
  text = string.gsub(text, '"', "&quot;")
  text = string.gsub(text, "'", "&apos;")
  return text
end

local function xml_unescape(value)
  local text = tostring(value or "")
  text = string.gsub(text, "&lt;", "<")
  text = string.gsub(text, "&gt;", ">")
  text = string.gsub(text, "&quot;", '"')
  text = string.gsub(text, "&apos;", "'")
  text = string.gsub(text, "&amp;", "&")
  return text
end

local function p_string(value)
  return "<param><value><string>" .. xml_escape(value) .. "</string></value></param>"
end

local function p_int(value)
  return "<param><value><int>" .. tostring(math.floor(tonumber(value) or 0)) .. "</int></value></param>"
end

local function p_struct(members)
  local parts = { "<param><value><struct>" }
  for key, value in pairs(members) do
    parts[#parts + 1] = "<member><name>" .. xml_escape(key) .. "</name>"
    if type(value) == "number" then
      parts[#parts + 1] = "<value><int>" .. tostring(math.floor(value)) .. "</int></value>"
    else
      parts[#parts + 1] = "<value><string>" .. xml_escape(value) .. "</string></value>"
    end
    parts[#parts + 1] = "</member>"
  end
  parts[#parts + 1] = "</struct></value></param>"
  return table.concat(parts)
end

-- 返回指定标签的闭合位置（假定 init 位于开标签之后）。
local function find_close(text, tag, init)
  local open = "<" .. tag .. ">"
  local close = "</" .. tag .. ">"
  local depth = 1
  local pos = init
  while true do
    local o = string.find(text, open, pos, true)
    local c = string.find(text, close, pos, true)
    if not c then return nil end
    if o and o < c then
      depth = depth + 1
      pos = o + #open
    else
      depth = depth - 1
      if depth == 0 then return c, c + #close end
      pos = c + #close
    end
  end
end

local parse_value_inner

local function parse_struct(body)
  local result = {}
  local pos = 1
  while true do
    local ms, me = string.find(body, "<member>", pos, true)
    if not ms then break end
    local mc, after = find_close(body, "member", me + 1)
    if not mc then break end
    local block = string.sub(body, me + 1, mc - 1)
    local name = string.match(block, "<name>(.-)</name>")
    local vs, ve = string.find(block, "<value>", 1, true)
    if name and vs then
      local vc = find_close(block, "value", ve + 1)
      if vc then
        result[xml_unescape(name)] = parse_value_inner(string.sub(block, ve + 1, vc - 1))
      end
    end
    pos = after
  end
  return result
end

local function parse_array(body)
  local result = {}
  local pos = 1
  while true do
    local vs, ve = string.find(body, "<value>", pos, true)
    if not vs then break end
    local vc, after = find_close(body, "value", ve + 1)
    if not vc then break end
    result[#result + 1] = parse_value_inner(string.sub(body, ve + 1, vc - 1))
    pos = after
  end
  return result
end

parse_value_inner = function(inner)
  local text = trim(inner)
  if text == "" then return nil end
  local tag = string.match(text, "^<([%w_%-%.]+)>")
  if not tag then return xml_unescape(text) end
  local open = "<" .. tag .. ">"
  local close = "</" .. tag .. ">"
  if string.sub(text, 1, #open) ~= open then return xml_unescape(text) end
  if string.sub(text, -#close) ~= close then return xml_unescape(text) end
  local body = string.sub(text, #open + 1, #text - #close)
  if tag == "int" or tag == "i4" or tag == "double" then return tonumber(body) end
  if tag == "boolean" then
    local value = trim(body)
    return value == "1" or lower(value) == "true"
  end
  if tag == "string" then return xml_unescape(body) end
  if tag == "struct" then return parse_struct(body) end
  if tag == "array" then return parse_array(body) end
  return xml_unescape(body)
end

local function parse_rpc(body)
  local fault_at = string.find(body, "<fault>", 1, true)
  if fault_at then
    local _, ve = string.find(body, "<value>", fault_at, true)
    if not ve then return nil, "gandi: malformed RPC fault" end
    local vc = find_close(body, "value", ve + 1)
    if not vc then return nil, "gandi: malformed RPC fault" end
    local fault = parse_value_inner(string.sub(body, ve + 1, vc - 1))
    if type(fault) ~= "table" then return nil, "gandi: RPC fault" end
    return nil, "gandi RPC fault " .. tostring(fault.faultCode or "") .. ": " .. tostring(fault.faultString or "")
  end

  local ps = string.find(body, "<params>", 1, true)
  if not ps then return nil, "gandi: malformed RPC response" end
  local _, ve = string.find(body, "<value>", ps, true)
  if not ve then return nil, "gandi: missing RPC result" end
  local vc = find_close(body, "value", ve + 1)
  if not vc then return nil, "gandi: unterminated RPC result" end
  return parse_value_inner(string.sub(body, ve + 1, vc - 1))
end

local function rpc(api_key, method, params)
  local body = '<?xml version="1.0"?><methodCall><methodName>' .. method ..
    '</methodName><params>' .. table.concat(params) .. '</params></methodCall>'
  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE,
    headers = { ["Accept"] = "text/xml" },
    body = body,
    content_type = "text/xml",
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "gandi: RPC HTTP " .. tostring(response.status) .. " " ..
      lactssl.util.truncate_utf8(trim(response.body), 300)
  end
  return parse_rpc(response.body)
end

local function api_key_of(ctx)
  local key = lactssl.cfg.string(ctx.config or {}, "api_key", "")
  if key == "" then return nil, "gandi: api_key is required" end
  return key
end

local function zone_id_of(api_key, zone)
  local info, err = rpc(api_key, "domain.info", { p_string(api_key), p_string(zone) })
  if not info then return nil, err end
  if type(info) ~= "table" then return nil, "gandi: invalid domain.info response" end
  local zone_id = tonumber(info.zone_id)
  if not zone_id or zone_id == 0 then
    return nil, "gandi: could not find zone_id for " .. zone
  end
  return zone_id
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local api_key, err = api_key_of(ctx)
  if not api_key then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(challenge.fqdn)
  if not zone then return nil, zone_err end
  local sub = relative_name(challenge.fqdn, zone)

  local zone_id, id_err = zone_id_of(api_key, zone)
  if not zone_id then return nil, id_err end

  local version, version_err = rpc(api_key, "domain.zone.version.new", { p_string(api_key), p_int(zone_id) })
  if not version then return nil, version_err end
  version = tonumber(version)
  if not version or version == 0 then return nil, "gandi: could not create a new zone version" end

  local added, add_err = rpc(api_key, "domain.zone.record.add", {
    p_string(api_key), p_int(zone_id), p_int(version),
    p_struct({ type = "TXT", name = sub, value = challenge.value, ttl = TTL }),
  })
  if not added then return nil, "gandi: add TXT record: " .. tostring(add_err) end

  local activated, activate_err = rpc(api_key, "domain.zone.version.set", {
    p_string(api_key), p_int(zone_id), p_int(version),
  })
  if not activated then return nil, "gandi: activate zone version: " .. tostring(activate_err) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local api_key, err = api_key_of(ctx)
  if not api_key then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(challenge.fqdn)
  if not zone then return nil, zone_err end
  local sub = relative_name(challenge.fqdn, zone)

  local zone_id, id_err = zone_id_of(api_key, zone)
  if not zone_id then return nil, id_err end

  local version, version_err = rpc(api_key, "domain.zone.version.new", { p_string(api_key), p_int(zone_id) })
  if not version then return nil, version_err end
  version = tonumber(version)
  if not version or version == 0 then return nil, "gandi: could not create a new zone version" end

  local deleted, delete_err = rpc(api_key, "domain.zone.record.delete", {
    p_string(api_key), p_int(zone_id), p_int(version),
    p_struct({ type = "TXT", name = sub, value = challenge.value }),
  })
  if deleted == nil then return nil, "gandi: delete TXT record: " .. tostring(delete_err) end

  if tonumber(deleted) and tonumber(deleted) > 0 then
    local activated, activate_err = rpc(api_key, "domain.zone.version.set", {
      p_string(api_key), p_int(zone_id), p_int(version),
    })
    if not activated then return nil, "gandi: activate zone version: " .. tostring(activate_err) end
  else
    lactssl.log.debug("gandi: no matching TXT record for " .. strip_dot(challenge.fqdn))
  end
  return true
end

return plugin
