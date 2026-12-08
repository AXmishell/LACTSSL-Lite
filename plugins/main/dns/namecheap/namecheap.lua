-- lactssl-plugin-files: {"i18n.json":"7e4f4798c39496fda759a4711564d03b87da9785739da723ba2a1f9e0f6d3009","icon.svg":"86618befe2c5aa7c02b8e46c7794827d40602ad825716b95f46b188e43c0865c","plugin.json":"c74804d3328c2e567c8bdf1058ffbfdfbb29cb0118a65277f48084ef6a9b66e0"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "namecheap",
  name = "Namecheap",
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
            key = "api_user",
            label = "",
            label_key = "meta.field.api_user.label",
            required = true,
            type = "text",
          },
          {
            key = "api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
          {
            help_key = "meta.field.source_ip.help",
            key = "source_ip",
            label = "",
            label_key = "meta.field.source_ip.label",
            type = "text",
          },
        },
        id = "namecheap",
        name = "Namecheap",
      },
    },
  },
}

local base_url = "https://api.namecheap.com/xml.response"
local ip_url = "https://dynamicdns.park-your-domain.com/getip"
local ttl = 120
local second_level = {
  ["co.uk"] = true, ["org.uk"] = true, ["me.uk"] = true, ["ac.uk"] = true,
  ["com.au"] = true, ["net.au"] = true, ["org.au"] = true, ["edu.au"] = true,
  ["co.jp"] = true, ["ne.jp"] = true, ["or.jp"] = true,
  ["co.nz"] = true, ["net.nz"] = true, ["org.nz"] = true,
  ["co.za"] = true, ["org.za"] = true,
  ["com.cn"] = true, ["net.cn"] = true, ["org.cn"] = true, ["gov.cn"] = true,
  ["com.hk"] = true, ["com.tw"] = true, ["com.sg"] = true,
  ["co.kr"] = true, ["or.kr"] = true,
  ["com.mx"] = true, ["com.tr"] = true, ["com.br"] = true, ["com.ar"] = true,
  ["co.in"] = true, ["net.in"] = true, ["org.in"] = true,
  ["co.il"] = true, ["co.id"] = true, ["co.th"] = true, ["com.ph"] = true,
  ["com.my"] = true, ["com.vn"] = true, ["com.pl"] = true,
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
  return lactssl.util.truncate_utf8(text, 300)
end

local function xml_unescape(value)
  value = string.gsub(value or "", "&#x(%x+);", function(code)
    local number = tonumber(code, 16)
    if number then return string.char(number) end
    return ""
  end)
  value = string.gsub(value, "&#(%d+);", function(code)
    local number = tonumber(code)
    if number then return string.char(number) end
    return ""
  end)
  value = string.gsub(value, "&quot;", '"')
  value = string.gsub(value, "&apos;", "'")
  value = string.gsub(value, "&lt;", "<")
  value = string.gsub(value, "&gt;", ">")
  value = string.gsub(value, "&amp;", "&")
  return value
end

local function attributes_of(text)
  local attributes = {}
  for key, value in string.gmatch(text or "", '([%w_:%-]+)%s*=%s*"([^"]*)"') do
    attributes[key] = xml_unescape(value)
  end
  return attributes
end

local function api_error(body)
  local detail = string.match(body or "", "<Error%s+[^>]->(.-)</Error>")
  if not detail then detail = string.match(body or "", "<Error%s+[^>]-/>") end
  if detail and detail ~= "" then return lactssl.util.trim(xml_unescape(detail)) end
  return nil
end

local function api_ok(body)
  local status = string.match(body or "", '<ApiResponse%s+[^>]-Status%s*=%s*"([^"]*)"')
  return status == nil or lower(status) == "ok"
end

local function credentials(ctx)
  local config = ctx.config or {}
  local apiUser = lactssl.cfg.string(config, "api_user", "")
  local apiKey = lactssl.cfg.string(config, "api_key", "")
  if apiUser == "" or apiKey == "" then
    return nil, nil, nil, "namecheap api user and api key are required"
  end

  local clientIP = lactssl.cfg.string(config, "source_ip", "")
  if clientIP == "" then
    local response, err = lactssl.http.request({
      method = "GET",
      url = ip_url,
      timeout_ms = 15000,
    })
    if err then return nil, nil, nil, err end
    if not response.ok then
      return nil, nil, nil, "namecheap client IP lookup failed: " .. describe(response)
    end
    clientIP = lactssl.util.trim(response.body or "")
  end
  if clientIP == "" then return nil, nil, nil, "namecheap client IP is required" end

  return apiUser, apiKey, clientIP
end

local function base_params(apiUser, apiKey, clientIP, command)
  return {
    ApiUser = apiUser,
    ApiKey = apiKey,
    UserName = apiUser,
    Command = command,
    ClientIp = clientIP,
  }
end

local function parse_hosts(body)
  local hosts = {}
  for raw in string.gmatch(body or "", "<host%s+([^>]*)>") do
    local attributes = attributes_of(raw)
    if attributes.Name and attributes.Type then
      hosts[#hosts + 1] = {
        Name = attributes.Name,
        Type = attributes.Type,
        Address = attributes.Address or "",
        MXPref = attributes.MXPref or "",
        TTL = attributes.TTL or "",
      }
    end
  end
  return hosts
end

local function get_hosts(ctx, sld, tld)
  local apiUser, apiKey, clientIP, authErr = credentials(ctx)
  if not apiUser then return nil, authErr end

  local query = base_params(apiUser, apiKey, clientIP, "namecheap.domains.dns.getHosts")
  query.SLD = sld
  query.TLD = tld

  local response, err = lactssl.http.request({
    method = "GET",
    url = base_url,
    query = query,
    headers = { ["Accept"] = "text/xml" },
    timeout_ms = 60000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "namecheap getHosts failed: " .. describe(response)
  end

  local body = response.body or ""
  if not api_ok(body) then
    return nil, "namecheap getHosts failed: " .. (api_error(body) or "unknown error")
  end
  local errorText = api_error(body)
  if errorText then return nil, "namecheap getHosts failed: " .. errorText end

  return parse_hosts(body)
end

local function set_hosts(ctx, sld, tld, hosts)
  local apiUser, apiKey, clientIP, authErr = credentials(ctx)
  if not apiUser then return nil, authErr end

  local form = base_params(apiUser, apiKey, clientIP, "namecheap.domains.dns.setHosts")
  form.SLD = sld
  form.TLD = tld
  for index, host in ipairs(hosts) do
    local suffix = tostring(index)
    form["HostName" .. suffix] = host.Name
    form["RecordType" .. suffix] = host.Type
    form["Address" .. suffix] = host.Address
    form["MXPref" .. suffix] = host.MXPref
    form["TTL" .. suffix] = host.TTL
  end

  local response, err = lactssl.http.request({
    method = "POST",
    url = base_url,
    form = form,
    headers = { ["Accept"] = "text/xml" },
    timeout_ms = 60000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "namecheap setHosts failed: " .. describe(response)
  end

  local body = response.body or ""
  if not api_ok(body) then
    return nil, "namecheap setHosts failed: " .. (api_error(body) or "unknown error")
  end
  local errorText = api_error(body)
  if errorText then return nil, "namecheap setHosts failed: " .. errorText end

  local resultTag = string.match(body, "<DomainDNSSetHostsResult%s+([^>]*)>")
    or string.match(body, "<DomainDNSSetHostsResult%s+([^>]*)/>")
  if resultTag then
    local attributes = attributes_of(resultTag)
    if lower(attributes.IsSuccess or "") ~= "true" then
      return nil, "namecheap setHosts failed: IsSuccess is not true"
    end
  end

  return true
end

local function check_credentials(ctx)
  local config = ctx.config or {}
  if lactssl.cfg.string(config, "api_user", "") == "" then
    return nil, "namecheap api user and api key are required"
  end
  if lactssl.cfg.string(config, "api_key", "") == "" then
    return nil, "namecheap api user and api key are required"
  end
  return true
end

local function pseudo_record(ctx)
  local domain = lower(unfqdn(ctx.domain or ""))
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do labels[#labels + 1] = label end
  local count = #labels
  if count < 2 then return nil, "invalid domain name \"" .. domain .. "\"" end

  local tldLabels = 1
  local lastTwo = labels[count - 1] .. "." .. labels[count]
  if count >= 3 and second_level[lastTwo] then tldLabels = 2 end

  local sldIndex = count - tldLabels
  if sldIndex < 1 then return nil, "invalid domain name \"" .. domain .. "\"" end

  local sld = labels[sldIndex]
  local tld = table.concat(labels, ".", sldIndex + 1, count)
  local zone = sld .. "." .. tld

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn or ""))
  local key
  if fqdn == zone then
    key = "@"
  elseif string.sub(fqdn, -#zone - 1) == "." .. zone then
    key = string.sub(fqdn, 1, -#zone - 2)
  else
    key = fqdn
  end

  return {
    key = key,
    value = challenge.value,
    sld = sld,
    tld = tld,
  }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local record, recordErr = pseudo_record(ctx)
  if not record then return nil, "namecheap: " .. recordErr end

  local hosts, err = get_hosts(ctx, record.sld, record.tld)
  if not hosts then return nil, err end

  hosts[#hosts + 1] = {
    Name = record.key,
    Type = "TXT",
    Address = record.value,
    MXPref = "10",
    TTL = tostring(ttl),
  }

  return set_hosts(ctx, record.sld, record.tld, hosts)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local record, recordErr = pseudo_record(ctx)
  if not record then return nil, "namecheap: " .. recordErr end

  local hosts, err = get_hosts(ctx, record.sld, record.tld)
  if not hosts then return nil, err end

  local remaining = {}
  local found = false
  for _, host in ipairs(hosts) do
    if host.Name == record.key and string.upper(host.Type) == "TXT" then
      found = true
    else
      remaining[#remaining + 1] = host
    end
  end

  if not found then return true end
  return set_hosts(ctx, record.sld, record.tld, remaining)
end

return plugin
