-- lactssl-plugin-files: {"i18n.json":"a85fdcd4245c63042836fae98c56ff8760e49ea2b180aa48ad5c6e19610667ab","plugin.json":"cf560dfbeddbd1a8475bb8b4560a40db288a5d18868559c1da4a78da67c5e334"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "allinkl",
  name = "All-Inkl",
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
            key = "all_inkl_login",
            label = "Login",
            required = true,
            type = "text",
          },
          {
            key = "all_inkl_password",
            label = "",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "allinkl",
        name = "All-Inkl",
      },
    },
  },
}

local kas_base = "https://kasapi.kasserver.com/soap"

-- Minimal SOAP/XML reader. The KAS API returns xml-soap encoded maps and
-- SOAP-ENC arrays; only element names, text and attributes are needed here.
local function xml_unescape(text)
  text = string.gsub(text, "&lt;", "<")
  text = string.gsub(text, "&gt;", ">")
  text = string.gsub(text, "&quot;", '"')
  text = string.gsub(text, "&apos;", "'")
  text = string.gsub(text, "&#(%d+);", function(code) return string.char(tonumber(code)) end)
  text = string.gsub(text, "&amp;", "&")
  return text
end

local function xml_escape(text)
  text = string.gsub(text, "&", "&amp;")
  text = string.gsub(text, "<", "&lt;")
  text = string.gsub(text, ">", "&gt;")
  return text
end

local function xml_parse(text)
  local root = { tag = "#root", children = {}, attrs = {}, text = "" }
  local stack = { root }
  local pos = 1
  local length = #text
  while pos <= length do
    local start = string.find(text, "<", pos, true)
    local top = stack[#stack]
    if not start then
      top.text = top.text .. xml_unescape(string.sub(text, pos))
      break
    end
    if start > pos then
      top.text = top.text .. xml_unescape(string.sub(text, pos, start - 1))
    end
    local finish = string.find(text, ">", start, true)
    if not finish then break end
    local raw = string.sub(text, start + 1, finish - 1)
    local first = string.sub(raw, 1, 1)
    if first == "/" then
      if #stack > 1 then table.remove(stack) end
    elseif first ~= "?" and first ~= "!" then
      local name = string.match(raw, "^([^%s/>]+)")
      if name then
        local node = {
          tag = string.lower((string.gsub(name, "^.*:", ""))),
          children = {},
          attrs = {},
          text = "",
        }
        for key, value in string.gmatch(raw, "([%w_%-:%.]+)%s*=%s*[\"']([^\"']*)[\"']") do
          node.attrs[string.lower((string.gsub(key, "^.*:", "")))] = xml_unescape(value)
        end
        table.insert(top.children, node)
        if string.sub(raw, -1) ~= "/" then table.insert(stack, node) end
      end
    end
    pos = finish + 1
  end
  return root
end

local function find_tag(node, tag)
  for _, child in ipairs(node.children) do
    if child.tag == tag then return child end
    local found = find_tag(child, tag)
    if found then return found end
  end
  return nil
end

local function text_of(node)
  if not node then return "" end
  local out = node.text
  for _, child in ipairs(node.children) do out = out .. text_of(child) end
  return out
end

local function child_tag(node, tag)
  for _, child in ipairs(node.children) do
    if child.tag == tag then return child end
  end
  return nil
end

local value_of
local function map_of(node)
  local map = {}
  for _, child in ipairs(node.children) do
    if child.tag == "item" then
      local key = child_tag(child, "key")
      local value = child_tag(child, "value")
      if key and value then
        map[lactssl.util.trim(text_of(key))] = value_of(value)
      end
    end
  end
  return map
end

value_of = function(node)
  if #node.children == 0 then return lactssl.util.trim(text_of(node)) end
  local attrs = node.attrs or {}
  local is_array = attrs["arraytype"] ~= nil or
    string.lower(attrs["type"] or "") == "soap-enc:array"
  if is_array then
    local list = {}
    for _, child in ipairs(node.children) do
      if child.tag == "item" then list[#list + 1] = map_of(child) end
    end
    return list
  end
  return map_of(node)
end

local function response_value(body)
  local root = xml_parse(body)
  local fault = find_tag(root, "fault")
  if fault then
    local message = find_tag(fault, "faultstring")
    return nil, "allinkl: " .. lactssl.util.trim(text_of(message or fault))
  end
  local ret = find_tag(root, "return")
  if not ret then return nil, "allinkl: missing SOAP response payload" end
  if #ret.children == 0 then return lactssl.util.trim(text_of(ret)) end
  return map_of(ret)
end

local function post_xml(url, payload)
  local envelope = '<?xml version="1.0" encoding="UTF-8"?>' ..
    '<Envelope xmlns="http://schemas.xmlsoap.org/soap/envelope/">' ..
    '<Body>' .. payload .. '</Body></Envelope>'
  return lactssl.http.request({
    method = "POST",
    url = url,
    headers = { ["Accept"] = "text/xml" },
    body = envelope,
    content_type = "text/xml; charset=utf-8",
    timeout_ms = 30000,
  })
end

local function login(ctx)
  local cfg = ctx.config or {}
  local user = lactssl.cfg.string(cfg, "all_inkl_login", "")
  local password = lactssl.cfg.string(cfg, "all_inkl_password", "")
  if user == "" or password == "" then
    return nil, "allinkl: all_inkl_login and all_inkl_password are required"
  end
  return user, password
end

local function authenticate(ctx)
  local user, password = login(ctx)
  if not user then return nil, password end
  local params = lactssl.json.encode({
    kas_login = user,
    kas_auth_data = password,
    kas_auth_type = "plain",
    session_lifetime = 60,
    session_update_lifetime = "Y",
  })
  local res, err = post_xml(kas_base .. "/KasAuth.php",
    '<KasAuth xmlns="https://kasserver.com/"><Params>' .. xml_escape(params) .. '</Params></KasAuth>')
  if err then return nil, err end
  if not res.ok then return nil, "allinkl: authentication failed: " .. tostring(res.body) end
  local token, parseErr = response_value(res.body)
  if not token then return nil, parseErr end
  if type(token) ~= "string" or token == "" then return nil, "allinkl: empty session token" end
  return token
end

local function api(ctx, token, action, params)
  local user = login(ctx)
  if not user then return nil, "allinkl: missing credentials" end
  local payload = lactssl.json.encode({
    kas_login = user,
    kas_auth_type = "session",
    kas_auth_data = token,
    kas_action = action,
    KasRequestParams = params,
  })
  local res, err = post_xml(kas_base .. "/KasApi.php",
    '<KasApi xmlns="https://kasserver.com/"><Params>' .. xml_escape(payload) .. '</Params></KasApi>')
  if err then return nil, err end
  if not res.ok then return nil, "allinkl: " .. action .. " failed: " .. tostring(res.body) end
  local value, parseErr = response_value(res.body)
  if not value then return nil, parseErr end
  if type(value) ~= "table" then return nil, "allinkl: " .. action .. " returned an invalid response" end
  if type(value["Response"]) ~= "table" then
    return nil, "allinkl: " .. action .. " returned an invalid response"
  end
  return value["Response"]
end

local function suffix_candidates(host)
  local labels = {}
  for label in string.gmatch(host, "[^.]+") do labels[#labels + 1] = label end
  local out = {}
  for i = 1, #labels do out[#out + 1] = table.concat(labels, ".", i, #labels) end
  return out
end

local function find_zone(ctx, token, fqdn)
  local host = string.gsub(fqdn, "%.$", "")
  for _, candidate in ipairs(suffix_candidates(host)) do
    local response = api(ctx, token, "get_dns_settings", { zone_host = candidate })
    if response then return candidate, response end
  end
  return nil, "allinkl: no zone found for " .. fqdn
end

local function subdomain(fqdn, zone)
  local f = string.gsub(fqdn, "%.$", "")
  if f == zone then return "" end
  local suffix = "." .. zone
  if string.sub(f, -#suffix) == suffix then
    return string.sub(f, 1, #f - #suffix)
  end
  return f
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local token, err = authenticate(ctx)
  if not token then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local zone, response = find_zone(ctx, token, challenge.fqdn)
  if not zone then return nil, response end

  local sub = subdomain(challenge.fqdn, zone)
  local result = api(ctx, token, "add_dns_settings", {
    zone_host = zone,
    record_type = "TXT",
    record_name = sub,
    record_data = challenge.value,
    record_aux = 0,
  })
  if not result then return nil, "allinkl: add DNS record failed" end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local token, err = authenticate(ctx)
  if not token then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local zone, response = find_zone(ctx, token, challenge.fqdn)
  if not zone then return nil, response end

  local sub = subdomain(challenge.fqdn, zone)
  local info = response["ReturnInfo"]
  if type(info) ~= "table" then return true end

  for _, record in ipairs(info) do
    if type(record) == "table" and record.record_type == "TXT" and
      record.record_data == challenge.value and
      (record.record_name or "") == sub then
      local result = api(ctx, token, "delete_dns_settings", {
        record_id = tostring(record.record_id),
      })
      if not result then return nil, "allinkl: delete DNS record failed" end
    end
  end
  return true
end

return plugin
