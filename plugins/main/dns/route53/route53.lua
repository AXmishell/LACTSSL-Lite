-- lactssl-plugin-files: {"i18n.json":"acb81293e087a53852eb82c245cf6525f4d5c0f8bc00b7ee18ce85dd8a0b2cd7","plugin.json":"d01a4c65281912ab7ddd96169577c3e905ed0898f6b6718f1acbf89abd83aac5"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "route53",
  name = "AWS Route 53",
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
            help_key = "meta.field.access_key_id.help.route53",
            key = "access_key_id",
            label = "",
            label_key = "meta.field.access_key_id.label",
            type = "text",
          },
          {
            help_key = "meta.field.secret_access_key.help.route53",
            key = "secret_access_key",
            label = "",
            label_key = "meta.field.secret_access_key.label",
            secret = true,
            type = "password",
          },
          {
            key = "region",
            label = "",
            label_key = "meta.field.region.label",
            placeholder_key = "meta.field.region.placeholder.aws",
            type = "text",
          },
          {
            help_key = "meta.field.hosted_zone_id.help",
            key = "hosted_zone_id",
            label = "",
            label_key = "meta.field.hosted_zone_id.label",
            type = "text",
          },
          {
            default = "false",
            help_key = "meta.field.private_zone.help",
            key = "private_zone",
            label = "",
            label_key = "meta.field.private_zone.label",
            options = {
              {
                label = "",
                label_key = "meta.field.boolean.false",
                value = "false",
              },
              {
                label = "",
                label_key = "meta.field.boolean.true",
                value = "true",
              },
            },
            type = "select",
          },
        },
        id = "route53",
        name = "AWS Route 53",
      },
    },
  },
}

local host = "route53.amazonaws.com"
local region = "us-east-1"
local service = "route53"
local ttl = 10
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

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function unfqdn(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function lower(value)
  return string.lower(trim(value))
end

local function labels_of(name)
  local labels = {}
  for label in string.gmatch(name, "[^.]+") do labels[#labels + 1] = label end
  return labels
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

local function xml_escape(value)
  local text = tostring(value or "")
  text = string.gsub(text, "&", "&amp;")
  text = string.gsub(text, "<", "&lt;")
  text = string.gsub(text, ">", "&gt;")
  return text
end

local function tag_value(block, tag)
  local value = string.match(block, "<" .. tag .. ">(.-)</" .. tag .. ">")
  if value then return xml_unescape(value) end
  return nil
end

local function soa_name(data)
  for _, key in ipairs({ "Answer", "Authority" }) do
    local records = data[key]
    if type(records) == "table" then
      for _, record in ipairs(records) do
        if tonumber(record.type or 0) == 6 and record.name then
          local owner = string.lower(unfqdn(record.name))
          if owner ~= "" then return owner end
        end
      end
    end
  end
  return nil
end

local function lookup_soa(name)
  for _, url in ipairs(doh_urls) do
    local response = lactssl.http.request({
      method = "GET",
      url = url,
      query = { name = name, type = "SOA" },
      headers = { ["Accept"] = "application/dns-json" },
      timeout_ms = 8000,
    })
    if response and response.ok then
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
  local labels = labels_of(fqdn)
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

local function find_zone(fqdn)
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

local function credentials(ctx)
  local config = ctx.config or {}
  local access_key = trim(lactssl.cfg.string(config, "access_key_id", ""))
  local secret = trim(lactssl.cfg.string(config, "secret_access_key", ""))
  if access_key == "" then return nil, "route53 access_key_id is required" end
  if secret == "" then return nil, "route53 secret_access_key is required" end
  return access_key, secret
end

local function sign(ctx, method, path, query, body, content_type)
  local access_key, secret = credentials(ctx)
  if not access_key then return nil, secret end
  local config = ctx.config or {}
  local session_token = trim(lactssl.cfg.string(config, "session_token", ""))

  local now = lactssl.time.now()
  local amz_date = lactssl.time.format_utc(now, "20060102T150405Z")
  local short_date = lactssl.time.format_utc(now, "20060102")
  local payload_hash = lactssl.crypto.sha256(body or "")

  local values = {
    host = host,
    ["x-amz-date"] = amz_date,
  }
  if session_token ~= "" then values["x-amz-security-token"] = session_token end
  if body and #body > 0 and content_type and content_type ~= "" then
    values["content-type"] = content_type
  end

  local names = {}
  for name in pairs(values) do names[#names + 1] = name end
  table.sort(names)
  local lines = {}
  for _, name in ipairs(names) do
    lines[#lines + 1] = name .. ":" .. trim(values[name]) .. "\n"
  end
  local canonical_headers = table.concat(lines)
  local signed_headers = table.concat(names, ";")

  local canonical_request = table.concat({
    method,
    path,
    query or "",
    canonical_headers,
    signed_headers,
    payload_hash,
  }, "\n")
  local scope = short_date .. "/" .. region .. "/" .. service .. "/aws4_request"
  local string_to_sign = "AWS4-HMAC-SHA256\n" .. amz_date .. "\n" .. scope
    .. "\n" .. lactssl.crypto.sha256(canonical_request)

  local k_date = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256("AWS4" .. secret, short_date))
  local k_region = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(k_date, region))
  local k_service = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(k_region, service))
  local k_signing = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(k_service, "aws4_request"))
  local signature = lactssl.crypto.hmac_sha256(k_signing, string_to_sign)

  local headers = {
    ["X-Amz-Date"] = amz_date,
    ["Authorization"] = "AWS4-HMAC-SHA256 Credential=" .. access_key .. "/" .. scope
      .. ", SignedHeaders=" .. signed_headers .. ", Signature=" .. signature,
  }
  if session_token ~= "" then headers["X-Amz-Security-Token"] = session_token end
  if content_type and content_type ~= "" then headers["Content-Type"] = content_type end
  return headers, nil
end

local function encode_query(params)
  local keys = {}
  for key in pairs(params) do keys[#keys + 1] = key end
  table.sort(keys)
  local parts = {}
  for _, key in ipairs(keys) do
    parts[#parts + 1] = lactssl.encoding.rfc3986_encode(key, true) .. "="
      .. lactssl.encoding.rfc3986_encode(tostring(params[key] or ""), true)
  end
  return table.concat(parts, "&")
end

local function call(ctx, method, path, query, body, content_type)
  local query_string = encode_query(query or {})
  local headers, signErr = sign(ctx, method, path, query_string, body, content_type)
  if not headers then return nil, signErr end

  local url = "https://" .. host .. path
  if query_string ~= "" then url = url .. "?" .. query_string end
  local options = {
    method = method,
    url = url,
    headers = headers,
    timeout_ms = 30000,
  }
  if body and body ~= "" then
    options.body = body
    options.content_type = content_type
  end
  return lactssl.http.request(options)
end

local function describe(response)
  local body = trim(response and response.body or "")
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  local message = string.match(body, "<Message>(.-)</Message>")
  if message then return lactssl.util.truncate_utf8(xml_unescape(message), 300) end
  return lactssl.util.truncate_utf8(body, 300)
end

local function strip_zone_prefix(value)
  local id = trim(value)
  local pos = string.find(id, "/hostedzone/", 1, true)
  if pos then return string.sub(id, pos + #"/hostedzone/") end
  return id
end

local function hosted_zone_id(ctx, fqdn)
  local config = ctx.config or {}
  local configured = trim(lactssl.cfg.string(config, "hosted_zone_id", ""))
  if configured ~= "" then return strip_zone_prefix(configured) end

  local auth_zone = find_zone(unfqdn(fqdn))
  if auth_zone == "" then return nil, "route53 could not determine the zone for " .. fqdn end
  local response, err = call(ctx, "GET", "/2013-04-01/hostedzonesbyname", {
    dnsname = auth_zone,
    maxitems = "100",
  }, nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "route53 list hosted zones failed: " .. describe(response)
  end

  local private = lactssl.cfg.bool(config, "private_zone")
  for block in string.gmatch(response.body or "", "<HostedZone>(.-)</HostedZone>") do
    local name = tag_value(block, "Name")
    local id = tag_value(block, "Id")
    local zone_private = string.find(block, "<PrivateZone>true</PrivateZone>", 1, true) ~= nil
    if name and id and lower(name) == auth_zone .. "." and zone_private == private then
      return strip_zone_prefix(id)
    end
  end
  return nil, "route53 could not find a hosted zone for " .. auth_zone
end

local function list_txt_set(ctx, zone_id, fqdn)
  local response, err = call(ctx, "GET",
    "/2013-04-01/hostedzone/" .. lactssl.encoding.url_path_escape(zone_id) .. "/rrset",
    { maxitems = "100", name = fqdn, type = "TXT" }, nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "route53 list record sets failed: " .. describe(response)
  end

  local values = {}
  local record_ttl
  for block in string.gmatch(response.body or "", "<ResourceRecordSet>(.-)</ResourceRecordSet>") do
    local name = tag_value(block, "Name")
    local record_type = tag_value(block, "Type")
    if name and lower(name) == fqdn and string.upper(trim(record_type or "")) == "TXT" then
      record_ttl = tonumber(tag_value(block, "TTL") or "") or record_ttl
      for value in string.gmatch(block, "<ResourceRecord>%s*<Value>(.-)</Value>") do
        values[#values + 1] = xml_unescape(value)
      end
    end
  end
  if #values == 0 and not record_ttl then return nil end
  return { ttl = record_ttl or ttl, values = values }
end

local function change_body(action, fqdn, record_ttl, values)
  local records = {}
  for _, value in ipairs(values) do
    records[#records + 1] = "<ResourceRecord><Value>" .. xml_escape(value) .. "</Value></ResourceRecord>"
  end
  return '<?xml version="1.0" encoding="UTF-8"?>'
    .. '<ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/">'
    .. '<ChangeBatch><Comment>Managed by LACTSSL-Lite</Comment><Changes><Change>'
    .. '<Action>' .. action .. '</Action><ResourceRecordSet>'
    .. '<Name>' .. xml_escape(fqdn) .. '</Name><Type>TXT</Type><TTL>' .. tostring(record_ttl) .. '</TTL>'
    .. '<ResourceRecords>' .. table.concat(records) .. '</ResourceRecords>'
    .. '</ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>'
end

local function change_record(ctx, zone_id, action, fqdn, record_ttl, values)
  local body = change_body(action, fqdn, record_ttl, values)
  local response, err = call(ctx, "POST",
    "/2013-04-01/hostedzone/" .. lactssl.encoding.url_path_escape(zone_id) .. "/rrset/",
    nil, body, "application/xml")
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "route53 change record set failed: " .. describe(response)
  end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone_id, zoneErr = hosted_zone_id(ctx, fqdn)
  if not zone_id or zone_id == "" then return nil, zoneErr end

  local existing, listErr = list_txt_set(ctx, zone_id, fqdn)
  if listErr then return nil, listErr end

  local real_value = '"' .. challenge.value .. '"'
  local values = {}
  local record_ttl = ttl
  if existing then
    record_ttl = existing.ttl
    for _, value in ipairs(existing.values) do
      if value == real_value then return true end
      values[#values + 1] = value
    end
  end
  values[#values + 1] = real_value

  return change_record(ctx, zone_id, "UPSERT", fqdn, record_ttl, values)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone_id, zoneErr = hosted_zone_id(ctx, fqdn)
  if not zone_id or zone_id == "" then return nil, zoneErr end

  local existing, listErr = list_txt_set(ctx, zone_id, fqdn)
  if listErr then return nil, listErr end
  if not existing then return true end

  local real_value = '"' .. challenge.value .. '"'
  local remaining = {}
  local removed = false
  for _, value in ipairs(existing.values) do
    if value == real_value then
      removed = true
    else
      remaining[#remaining + 1] = value
    end
  end
  if not removed then return true end

  if #remaining == 0 then
    return change_record(ctx, zone_id, "DELETE", fqdn, existing.ttl, existing.values)
  end
  return change_record(ctx, zone_id, "UPSERT", fqdn, existing.ttl, remaining)
end

return plugin
