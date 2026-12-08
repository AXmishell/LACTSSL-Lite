-- lactssl-plugin-files: {"i18n.json":"7b5d9d0a89cfc323a7b2abf5f7c5f41086fb6b0dfc8649963c96a71e3029c053","plugin.json":"db2b0354c9c6d6dc3d4944e540669fe7d45bf8f6c73a2a2612d50eb5b0a96c94"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "nicru",
  name = "RU CENTER",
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
            key = "nicru_user",
            label = "",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "nicru_password",
            label = "",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "nicru_service_id",
            label = "Service ID",
            required = true,
            type = "text",
          },
          {
            key = "nicru_secret",
            label = "",
            label_key = "meta.field.api_secret.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "nicru",
        name = "RU CENTER",
      },
    },
  },
}

local base_url = "https://api.nic.ru/dns-master"
local token_url = "https://api.nic.ru/oauth/token"
local scope = ".+:/dns-master/.+"
local ttl = 30
local doh_urls = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://cloudflare-dns.com/dns-query",
}
local second_level = {
  ["co.uk"] = true, ["org.uk"] = true, ["me.uk"] = true,
  ["com.au"] = true, ["net.au"] = true, ["org.au"] = true,
  ["co.jp"] = true, ["co.nz"] = true, ["co.za"] = true,
  ["com.cn"] = true, ["net.cn"] = true, ["org.cn"] = true, ["gov.cn"] = true,
  ["com.hk"] = true, ["com.tw"] = true, ["co.kr"] = true, ["com.sg"] = true,
  ["com.mx"] = true, ["com.tr"] = true, ["co.in"] = true, ["co.il"] = true,
  ["com.ar"] = true, ["com.pl"] = true, ["co.id"] = true, ["com.my"] = true,
  ["com.vn"] = true, ["co.th"] = true, ["com.ph"] = true, ["com.br"] = true,
}

local function unfqdn(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return "HTTP " .. tostring(response and response.status or 0) .. " " .. lactssl.util.truncate_utf8(text, 300)
end

local function labels_of(name)
  local labels = {}
  for label in string.gmatch(name, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function soa_name(data)
  for _, key in ipairs({ "Answer", "Authority" }) do
    local records = data[key]
    if type(records) == "table" then
      for _, record in ipairs(records) do
        if tonumber(record.type or 0) == 6 and record.name then
          local owner = lower(unfqdn(tostring(record.name)))
          if owner ~= "" then return owner end
        end
      end
    end
  end
  return nil
end

local function lookup_soa(name)
  for _, url in ipairs(doh_urls) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = url,
      query = { name = name, type = "SOA" },
      headers = { ["Accept"] = "application/dns-json" },
      timeout_ms = 8000,
    })
    if not err and response.ok then
      local data = lactssl.json.decode(response.body or "")
      if type(data) == "table" then
        local owner = soa_name(data)
        if owner then return owner end
      end
    end
  end
  return nil
end

local function guessed_zone(fqdn)
  local labels = labels_of(lower(unfqdn(fqdn)))
  if #labels <= 2 then return table.concat(labels, ".") end
  local last_two = labels[#labels - 1] .. "." .. labels[#labels]
  if second_level[last_two] and #labels >= 3 then
    return labels[#labels - 2] .. "." .. last_two
  end
  return last_two
end

local function zone_is_suffix(zone, fqdn)
  return #labels_of(zone) >= 2 and (zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone))
end

local function find_zone_dns(fqdn)
  local owner = lookup_soa(fqdn)
  if owner and zone_is_suffix(owner, fqdn) then return owner end
  local labels = labels_of(fqdn)
  for index = 2, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    owner = lookup_soa(candidate)
    if owner and zone_is_suffix(owner, candidate) then return owner end
  end
  return guessed_zone(fqdn)
end

local function subdomain(fqdn, zone)
  local name = lower(unfqdn(fqdn))
  local target = lower(unfqdn(zone))
  if name == target then return "@" end
  local suffix = "." .. target
  if string.sub(name, -#suffix) ~= suffix then
    return nil, name .. " is not a subdomain of " .. target
  end
  return string.sub(name, 1, #name - #suffix)
end

local function xml_unescape(text)
  text = string.gsub(text or "", "&lt;", "<")
  text = string.gsub(text, "&gt;", ">")
  text = string.gsub(text, "&quot;", '"')
  text = string.gsub(text, "&apos;", "'")
  text = string.gsub(text, "&#(%d+);", function(code) return string.char(tonumber(code)) end)
  text = string.gsub(text, "&amp;", "&")
  return text
end

local function xml_escape(text)
  text = string.gsub(text or "", "&", "&amp;")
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

local function find_tag(node, tag)
  for _, child in ipairs(node.children or {}) do
    if child.tag == tag then return child end
    local found = find_tag(child, tag)
    if found then return found end
  end
  return nil
end

local function collect_tags(node, tag, out)
  out = out or {}
  for _, child in ipairs(node.children or {}) do
    if child.tag == tag then out[#out + 1] = child end
    collect_tags(child, tag, out)
  end
  return out
end

local function text_of(node)
  if not node then return "" end
  local out = node.text or ""
  for _, child in ipairs(node.children or {}) do out = out .. text_of(child) end
  return lactssl.util.trim(out)
end

local function child_text(node, tag)
  for _, child in ipairs((node and node.children) or {}) do
    if child.tag == tag then return text_of(child) end
  end
  return ""
end

local function parse_response(body, action)
  if lactssl.util.trim(body or "") == "" then
    return {}
  end
  local root = xml_parse(body or "")
  local status = lower(text_of(find_tag(root, "status")))
  if status ~= "success" then
    local err = find_tag(root, "error")
    local message = text_of(err)
    local code = err and err.attrs and err.attrs.code or ""
    if message == "" then message = "unknown error" end
    return nil, "nicru: " .. action .. " failed: " .. message .. " (code " .. tostring(code) .. ")"
  end
  return root
end

local function credentials(ctx)
  local cfg = ctx.config or {}
  local user = lactssl.cfg.string(cfg, "nicru_user", "")
  local password = lactssl.cfg.string(cfg, "nicru_password", "")
  local service = lactssl.cfg.string(cfg, "nicru_service_id", "")
  local secret = lactssl.cfg.string(cfg, "nicru_secret", "")
  if user == "" or password == "" or service == "" or secret == "" then
    return nil, "nicru: nicru_user, nicru_password, nicru_service_id and nicru_secret are required"
  end
  return { user = user, password = password, service = service, secret = secret }
end

local function access_token(ctx)
  local creds, err = credentials(ctx)
  if not creds then return nil, err end

  local response, httpErr = lactssl.http.request({
    method = "POST",
    url = token_url,
    headers = { ["Accept"] = "application/json" },
    form = {
      grant_type = "password",
      username = creds.user,
      password = creds.password,
      client_id = creds.service,
      client_secret = creds.secret,
      scope = scope,
    },
    timeout_ms = 30000,
  })
  if httpErr then return nil, httpErr end
  if not response.ok then return nil, "nicru: oauth token request failed: " .. describe(response) end

  local data = lactssl.json.decode(response.body or "")
  if type(data) ~= "table" or tostring(data.access_token or "") == "" then
    return nil, "nicru: oauth token response did not contain access_token"
  end
  return tostring(data.access_token)
end

local function request(token, method, path, options)
  options = options or {}
  options.method = method
  options.url = base_url .. path
  options.headers = {
    ["Accept"] = "text/xml",
    ["Authorization"] = "Bearer " .. token,
  }
  options.timeout_ms = options.timeout_ms or 30000
  return lactssl.http.request(options)
end

local function find_zone_record(token, authZone)
  local response, err = request(token, "GET", "/zones")
  if err then return nil, err end
  if not response.ok then return nil, "nicru: list zones failed: " .. describe(response) end
  local root, parseErr = parse_response(response.body, "list zones")
  if not root then return nil, parseErr end

  local target = lower(unfqdn(authZone))
  for _, zone in ipairs(collect_tags(root, "zone")) do
    if lower(unfqdn(zone.attrs.name or "")) == target then
      return zone
    end
  end
  return nil, "nicru: zone not found for " .. authZone
end

local function get_records(token, service, zoneName)
  local response, err = request(token, "GET",
    "/services/" .. lactssl.encoding.url_path_escape(service)
      .. "/zones/" .. lactssl.encoding.url_path_escape(zoneName) .. "/records")
  if err then return nil, err end
  if not response.ok then return nil, "nicru: get records failed: " .. describe(response) end
  local root, parseErr = parse_response(response.body, "get records")
  if not root then return nil, parseErr end

  local records = {}
  for _, rr in ipairs(collect_tags(root, "rr")) do
    local txtNode = nil
    for _, child in ipairs(rr.children or {}) do
      if child.tag == "txt" then
        txtNode = child
        break
      end
    end
    records[#records + 1] = {
      id = rr.attrs.id,
      name = child_text(rr, "name"),
      type = child_text(rr, "type"),
      txt = txtNode and child_text(txtNode, "string") or nil,
    }
  end
  return records
end

local function commit(token, service, zoneName)
  local response, err = request(token, "POST",
    "/services/" .. lactssl.encoding.url_path_escape(service)
      .. "/zones/" .. lactssl.encoding.url_path_escape(zoneName) .. "/commit")
  if err then return nil, err end
  if not response.ok then return nil, "nicru: commit zone failed: " .. describe(response) end
  local root, parseErr = parse_response(response.body, "commit zone")
  if not root then return nil, parseErr end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local token, tokenErr = access_token(ctx)
  if not token then return nil, tokenErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zoneName = find_zone_dns(fqdn)
  local zone, zoneErr = find_zone_record(token, zoneName)
  if not zone then return nil, zoneErr end

  local authZone = unfqdn(zone.attrs.name or zoneName)
  local service = tostring(zone.attrs.service or "")
  if service == "" then return nil, "nicru: zone has no service attribute" end

  local name, subErr = subdomain(fqdn, authZone)
  if not name then return nil, "nicru: " .. subErr end

  local records, recordsErr = get_records(token, service, authZone)
  if not records then return nil, recordsErr end

  for _, record in ipairs(records) do
    if record.txt ~= nil and record.name == name and record.txt == challenge.value then
      return true
    end
  end

  local payload = '<?xml version="1.0" encoding="UTF-8"?>'
    .. "<request><rr-list><rr>"
    .. "<name>" .. xml_escape(name) .. "</name>"
    .. "<ttl>" .. tostring(ttl) .. "</ttl>"
    .. "<type>TXT</type>"
    .. "<txt><string>" .. xml_escape(challenge.value) .. "</string></txt>"
    .. "</rr></rr-list></request>"

  local response, err = request(token, "PUT",
    "/services/" .. lactssl.encoding.url_path_escape(service)
      .. "/zones/" .. lactssl.encoding.url_path_escape(authZone) .. "/records", {
      body = payload,
      content_type = "text/xml",
    })
  if err then return nil, err end
  if not response.ok then return nil, "nicru: add records failed: " .. describe(response) end
  local root, parseErr = parse_response(response.body, "add records")
  if not root then return nil, parseErr end

  local ok, commitErr = commit(token, service, authZone)
  if not ok then return nil, commitErr end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local token, tokenErr = access_token(ctx)
  if not token then return nil, tokenErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zoneName = find_zone_dns(fqdn)
  local zone, zoneErr = find_zone_record(token, zoneName)
  if not zone then
    local text = lower(tostring(zoneErr))
    if string.find(text, "zone not found", 1, true) then return true end
    return nil, zoneErr
  end

  local authZone = unfqdn(zone.attrs.name or zoneName)
  local service = tostring(zone.attrs.service or "")
  if service == "" then return nil, "nicru: zone has no service attribute" end

  local name, subErr = subdomain(fqdn, authZone)
  if not name then
    local text = lower(tostring(subErr))
    if string.find(text, "not a subdomain", 1, true) then return true end
    return nil, "nicru: " .. subErr
  end

  local records, recordsErr = get_records(token, service, authZone)
  if not records then return nil, recordsErr end

  local removed = 0
  for _, record in ipairs(records) do
    if record.txt ~= nil and record.id ~= nil
      and unfqdn(record.name) == name and record.txt == challenge.value then
      local response, err = request(token, "DELETE",
        "/services/" .. lactssl.encoding.url_path_escape(service)
          .. "/zones/" .. lactssl.encoding.url_path_escape(authZone)
          .. "/records/" .. lactssl.encoding.url_path_escape(tostring(record.id)))
      if err then return nil, err end
      if not response.ok and response.status ~= 404 then
        return nil, "nicru: delete record failed: " .. describe(response)
      end
      if response.status ~= 404 then
        local root, parseErr = parse_response(response.body, "delete record")
        if not root then return nil, parseErr end
        removed = removed + 1
      end
    end
  end

  if removed > 0 then
    local ok, commitErr = commit(token, service, authZone)
    if not ok then return nil, commitErr end
  end
  return true
end

return plugin
