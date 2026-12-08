-- lactssl-plugin-files: {"i18n.json":"cdc4fc70618a23901a1ae2430b5cc104c800f542454f722074b9b1a9119be470","plugin.json":"13ebc4bf1258b131f03d66c27f64b63b558413ce9c522fbf1d14aa1e3938c369"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "plesk",
  name = "Plesk",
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
            key = "plesk_server_base_url",
            label = "Server Base URL",
            required = true,
            type = "text",
          },
          {
            key = "plesk_username",
            label = "",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "plesk_password",
            label = "",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "plesk",
        name = "Plesk",
      },
    },
  },
}

local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://dns.google/resolve",
  "https://cloudflare-dns.com/dns-query",
}

local function trim(value) return lactssl.util.trim(tostring(value or "")) end
local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end
local function lower(value) return string.lower(tostring(value or "")) end

local function fail(prefix, response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  return nil, prefix .. ": HTTP " .. tostring(response and response.status or 0) .. " " .. body
end

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(strip_dot(domain), "[^.]+") do labels[#labels + 1] = label end
  return labels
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
      query = { name = strip_dot(name) .. ".", type = "SOA" },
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

local function zone_is_suffix(zone, fqdn)
  return zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone)
end

local function find_zone(fqdn)
  local owner = lookup_soa(fqdn)
  if owner and zone_is_suffix(owner, fqdn) then return owner end
  local labels = labels_of(fqdn)
  for index = 2, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    owner = lookup_soa(candidate)
    if owner and zone_is_suffix(owner, candidate) then return owner end
  end
  return nil, "could not determine zone for " .. strip_dot(fqdn)
end

local function subdomain(fqdn, zone)
  local name = strip_dot(fqdn)
  local zone_name = strip_dot(zone)
  if name == zone_name then return "" end
  local suffix = "." .. zone_name
  if string.sub(name, -#suffix) == suffix then
    return string.sub(name, 1, #name - #suffix)
  end
  return name
end

local function xml_unescape(text)
  text = string.gsub(text, "&#(%d+);", function(code) return string.char(tonumber(code)) end)
  text = string.gsub(text, "&lt;", "<")
  text = string.gsub(text, "&gt;", ">")
  text = string.gsub(text, "&quot;", '"')
  text = string.gsub(text, "&apos;", "'")
  text = string.gsub(text, "&amp;", "&")
  return text
end

local function xml_escape(text)
  text = string.gsub(tostring(text or ""), "&", "&amp;")
  text = string.gsub(text, "<", "&lt;")
  text = string.gsub(text, ">", "&gt;")
  text = string.gsub(text, '"', "&quot;")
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

local function child_tag(node, tag)
  if not node then return nil end
  for _, child in ipairs(node.children) do
    if child.tag == tag then return child end
  end
  return nil
end

local function find_tag(node, tag)
  if not node then return nil end
  for _, child in ipairs(node.children) do
    if child.tag == tag then return child end
    local found = find_tag(child, tag)
    if found then return found end
  end
  return nil
end

local function collect(node, tag, out)
  out = out or {}
  if not node then return out end
  for _, child in ipairs(node.children) do
    if child.tag == tag then out[#out + 1] = child end
    collect(child, tag, out)
  end
  return out
end

local function text_of(node)
  if not node then return "" end
  local out = node.text
  for _, child in ipairs(node.children) do out = out .. text_of(child) end
  return trim(out)
end

local function request(config, body)
  local base = string.gsub(lactssl.cfg.string(config, "plesk_server_base_url", ""), "/+$", "")
  local username = lactssl.cfg.string(config, "plesk_username", "")
  local password = lactssl.cfg.string(config, "plesk_password", "")
  if base == "" then return nil, "plesk server base URL is required" end
  if username == "" or password == "" then return nil, "plesk username and password are required" end

  local response, err = lactssl.http.request({
    method = "POST",
    url = base .. "/enterprise/control/agent.php",
    headers = {
      ["Content-Type"] = "text/xml",
      ["Http_auth_login"] = username,
      ["Http_auth_passwd"] = password,
    },
    body = body,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("plesk request failed", response) end

  local root = xml_parse(tostring(response.body or ""))
  local system = find_tag(root, "system")
  if system then
    local status = lower(text_of(child_tag(system, "status")))
    if status ~= "ok" then
      return nil, "plesk error: " .. text_of(child_tag(system, "errtext"))
    end
  end
  return root
end

local function result_ok(result)
  return result ~= nil and lower(text_of(child_tag(result, "status"))) == "ok"
end

local function get_site(config, domain)
  local root, err = request(config,
    "<packet><site><get><filter><name>" .. xml_escape(domain) .. "</name></filter></get></site></packet>")
  if not root then return nil, err end
  local result = find_tag(root, "result")
  if not result then return nil, "plesk site " .. domain .. " not found" end
  if not result_ok(result) then
    return nil, "plesk site lookup failed: " .. text_of(child_tag(result, "errtext"))
  end
  local id = tonumber(text_of(child_tag(result, "id")))
  if not id then return nil, "plesk site lookup did not return an id" end
  return id
end

local function add_record(config, siteID, host, value)
  local root, err = request(config,
    "<packet><dns><add_rec><site-id>" .. tostring(siteID) .. "</site-id>"
    .. "<type>TXT</type><host>" .. xml_escape(host) .. "</host>"
    .. "<value>" .. xml_escape(value) .. "</value></add_rec></dns></packet>")
  if not root then return nil, err end
  local operation = find_tag(root, "add_rec")
  local result = child_tag(operation, "result")
  if not result then return nil, "plesk add record returned no result" end
  if not result_ok(result) then
    return nil, "plesk add record failed: " .. text_of(child_tag(result, "errtext"))
  end
  return true
end

local function delete_record(config, recordID)
  local root, err = request(config,
    "<packet><dns><del_rec><filter><id>" .. tostring(recordID) .. "</id></filter></del_rec></dns></packet>")
  if not root then return nil, err end
  local operation = find_tag(root, "del_rec")
  local result = child_tag(operation, "result")
  if not result then return true end
  if not result_ok(result) then
    return nil, "plesk delete record failed: " .. text_of(child_tag(result, "errtext"))
  end
  return true
end

local function list_records(config, siteID)
  local root, err = request(config,
    "<packet><dns><get_rec><filter><site-id>" .. tostring(siteID)
    .. "</site-id></filter></get_rec></dns></packet>")
  if not root then return nil, err end
  local operation = find_tag(root, "get_rec")
  if not operation then return {} end
  local out = {}
  for _, result in ipairs(collect(operation, "result")) do
    if result_ok(result) then
      local data = child_tag(result, "data")
      if data then
        out[#out + 1] = {
          id = tonumber(text_of(child_tag(result, "id"))),
          type = trim(text_of(child_tag(data, "type"))),
          host = trim(text_of(child_tag(data, "host"))),
          value = trim(text_of(child_tag(data, "value"))),
        }
      end
    end
  end
  return out
end

local function unquote(value)
  local text = tostring(value or "")
  text = string.gsub(text, '^"', "")
  text = string.gsub(text, '"$', "")
  return text
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = ctx.config or {}
  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then return nil, zoneErr end
  local sub = subdomain(challenge.fqdn, zone)

  local siteID, siteErr = get_site(config, strip_dot(zone))
  if not siteID then return nil, siteErr end
  return add_record(config, siteID, sub, challenge.value)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = ctx.config or {}
  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then return nil, zoneErr end
  local fqdn = lower(strip_dot(challenge.fqdn))
  local sub = lower(subdomain(challenge.fqdn, zone))

  local siteID, siteErr = get_site(config, strip_dot(zone))
  if not siteID then return nil, siteErr end
  local records, listErr = list_records(config, siteID)
  if not records then return nil, listErr end

  for _, record in ipairs(records) do
    local host = lower(strip_dot(record.host or ""))
    local value = tostring(record.value or "")
    if lower(record.type or "") == "txt"
      and (host == fqdn or host == sub)
      and (value == challenge.value or unquote(value) == challenge.value)
      and record.id then
      local deleted, deleteErr = delete_record(config, record.id)
      if not deleted then return nil, deleteErr end
    end
  end
  return true
end

return plugin
