-- lactssl-plugin-files: {"i18n.json":"6d5a497487781a0195b2d85f2029f7bd504687132c4d7710e9e7c212d7c8042a","plugin.json":"a279b2db88dfe2def450e5389ce80a8c32b051967761e955dc99f041f6ebf6b2"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "vinyldns",
  name = "VinylDNS",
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
            key = "vinyldns_access_key",
            label = "",
            label_key = "meta.field.access_key.label",
            secret = true,
            type = "password",
          },
          {
            key = "vinyldns_secret_key",
            label = "",
            label_key = "meta.field.secret_key.label",
            secret = true,
            type = "password",
          },
          {
            key = "vinyldns_host",
            label = "Host",
            type = "text",
          },
          {
            key = "vinyldns_quote_value",
            label = "Quote Value",
            type = "text",
          },
        },
        id = "vinyldns",
        name = "VinylDNS",
      },
    },
  },
}

local TTL = 30
local REGION = "us-east-1"
local SERVICE = "VinylDNS"
local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://cloudflare-dns.com/dns-query",
}
local SECOND_LEVEL = {
  ["co.uk"] = true, ["org.uk"] = true, ["me.uk"] = true,
  ["com.au"] = true, ["net.au"] = true, ["org.au"] = true,
  ["co.jp"] = true, ["co.nz"] = true, ["co.za"] = true,
  ["com.cn"] = true, ["net.cn"] = true, ["org.cn"] = true,
  ["com.hk"] = true, ["com.tw"] = true, ["co.kr"] = true,
  ["com.sg"] = true, ["com.br"] = true, ["com.mx"] = true,
}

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

local function decode(response, action)
  if response == nil or response.body == nil or trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "vinyldns " .. action .. " returned invalid JSON"
  end
  return data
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
          local owner = lower(record.name)
          if owner ~= "" then return owner end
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
      local data = lactssl.json.decode(response.body or "")
      if type(data) == "table" then
        local owner = soa_name(data)
        if owner then return owner end
      end
    end
  end
  return nil
end

local function zone_is_suffix(zone, fqdn)
  return zone ~= "" and (zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone))
end

local function guessed_zone(fqdn)
  local labels = labels_of(lower(fqdn))
  if #labels <= 2 then return table.concat(labels, ".") end
  local last_two = labels[#labels - 1] .. "." .. labels[#labels]
  if SECOND_LEVEL[last_two] and #labels >= 3 then
    return labels[#labels - 2] .. "." .. last_two
  end
  return last_two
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

local function config_of(ctx)
  local cfg = (ctx and ctx.config) or {}
  local host = trim(lactssl.cfg.string(cfg, "vinyldns_host", ""))
  if host ~= "" and not string.find(host, "^https?://") then
    host = "https://" .. host
  end
  host = (string.gsub(host, "/+$", ""))
  local quote = lower(lactssl.cfg.string(cfg, "vinyldns_quote_value", ""))
  return {
    host = host,
    access_key = trim(lactssl.cfg.string(cfg, "vinyldns_access_key", "")),
    secret_key = trim(lactssl.cfg.string(cfg, "vinyldns_secret_key", "")),
    quote_value = quote == "true" or quote == "1" or quote == "yes" or quote == "on",
  }
end

local function validate(config)
  if config.access_key == "" or config.secret_key == "" then
    return nil, "vinyldns missing access key or secret key"
  end
  if config.host == "" then return nil, "vinyldns missing host" end
  return true
end

local function split_host(base)
  local scheme, rest = string.match(base, "^(https?)://(.+)$")
  if not scheme then return "https", base end
  local slash = string.find(rest, "/", 1, true)
  if slash then rest = string.sub(rest, 1, slash - 1) end
  return scheme, rest
end

local function encode_pairs(pairs)
  local encoded = {}
  for _, pair in ipairs(pairs or {}) do
    encoded[#encoded + 1] = {
      key = lactssl.encoding.rfc3986_encode(tostring(pair[1]), true),
      value = lactssl.encoding.rfc3986_encode(tostring(pair[2]), true),
    }
  end
  table.sort(encoded, function(left, right)
    if left.key == right.key then return left.value < right.value end
    return left.key < right.key
  end)
  local parts = {}
  for _, pair in ipairs(encoded) do
    parts[#parts + 1] = pair.key .. "=" .. pair.value
  end
  return table.concat(parts, "&")
end

local function sign_request(config, method, path, query, body)
  local _, host = split_host(config.host)
  local now = lactssl.time.now()
  local timestamp = lactssl.time.format_utc(now, "20060102T150405Z")
  local short_date = lactssl.time.format_utc(now, "20060102")

  local canonical_query = encode_pairs(query)
  local canonical_uri = lactssl.encoding.rfc3986_encode(path, false)
  local payload_hash = lactssl.crypto.sha256(body or "")

  local canonical_headers = "content-type:application/json\n"
    .. "host:" .. host .. "\n"
    .. "x-amz-date:" .. timestamp
  local signed_headers = "content-type;host;x-amz-date"

  local canonical_request = method .. "\n" .. canonical_uri .. "\n" .. canonical_query
    .. "\n" .. canonical_headers .. "\n\n" .. signed_headers .. "\n" .. payload_hash

  local scope = short_date .. "/" .. REGION .. "/" .. SERVICE .. "/aws4_request"
  local string_to_sign = "AWS4-HMAC-SHA256\n" .. timestamp .. "\n" .. scope
    .. "\n" .. lactssl.crypto.sha256(canonical_request)

  local k_date = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256("AWS4" .. config.secret_key, short_date))
  local k_region = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(k_date, REGION))
  local k_service = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(k_region, SERVICE))
  local k_signing = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(k_service, "aws4_request"))
  local signature = lactssl.crypto.hmac_sha256(k_signing, string_to_sign)

  local url = config.host .. path
  if canonical_query ~= "" then url = url .. "?" .. canonical_query end

  return {
    method = method,
    url = url,
    headers = {
      ["Accept"] = "application/json",
      ["Content-Type"] = "application/json",
      ["X-Amz-Date"] = timestamp,
      ["Authorization"] = "AWS4-HMAC-SHA256 Credential=" .. config.access_key .. "/" .. scope
        .. ", SignedHeaders=" .. signed_headers .. ", Signature=" .. signature,
    },
    timeout_ms = 30000,
  }, body
end

local function call(config, method, path, query, payload)
  local body = ""
  if payload ~= nil then body = lactssl.json.encode(payload) end
  local options, request_body = sign_request(config, method, path, query, body)
  if payload ~= nil then options.body = request_body end
  return lactssl.http.request(options)
end

local function zone_path(zone_name)
  return "/zones/name/" .. lactssl.encoding.url_path_escape(zone_name)
end

local function get_zone(config, zone_name)
  local response, err = call(config, "GET", zone_path(zone_name), nil, nil)
  if err then return nil, err end
  if response.status == 404 then
    return nil, "vinyldns zone not found: " .. zone_name
  end
  if not response.ok then
    return nil, "vinyldns get zone failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "get zone")
  if not data then return nil, decodeErr end
  if type(data.zone) ~= "table" or trim(data.zone.id or "") == "" then
    return nil, "vinyldns get zone returned no zone id"
  end
  return data.zone
end

local function list_record_sets(config, zone_id, host)
  local all = {}
  local start_from = nil
  while true do
    local query = { { "recordNameFilter", host } }
    if start_from and start_from ~= "" then
      query[#query + 1] = { "startFrom", start_from }
    end
    local response, err = call(config, "GET",
      "/zones/" .. lactssl.encoding.url_path_escape(zone_id) .. "/recordsets", query, nil)
    if err then return nil, err end
    if not response.ok then
      return nil, "vinyldns list record sets failed: " .. describe(response)
    end
    local data, decodeErr = decode(response, "list record sets")
    if not data then return nil, decodeErr end
    if type(data.recordSets) == "table" then
      for _, record_set in ipairs(data.recordSets) do all[#all + 1] = record_set end
    end
    local next_id = data.nextId
    if next_id == nil or trim(tostring(next_id)) == "" then break end
    start_from = tostring(next_id)
  end
  return all
end

local function find_record_set(config, zone_id, host)
  local sets, err = list_record_sets(config, zone_id, host)
  if not sets then return nil, err end
  local candidates = {}
  for _, record_set in ipairs(sets) do
    if type(record_set) == "table" and string.upper(tostring(record_set.type or "")) == "TXT" then
      candidates[#candidates + 1] = record_set
    end
  end
  if #candidates > 1 then
    return nil, "vinyldns ambiguous recordset definition for " .. host
  end
  return candidates[1]
end

local function record_value(config, value)
  if config.quote_value then return '"' .. value .. '"' end
  return value
end

local function record_texts(record_set)
  local out = {}
  if type(record_set.records) == "table" then
    for _, record in ipairs(record_set.records) do
      out[#out + 1] = tostring(record.text or "")
    end
  end
  return out
end

local function copy_records(record_set)
  local out = {}
  if type(record_set.records) == "table" then
    for _, record in ipairs(record_set.records) do
      local copy = {}
      for key, value in pairs(record) do copy[key] = value end
      out[#out + 1] = copy
    end
  end
  return out
end

local function create_record_set(config, zone_id, host, value)
  local response, err = call(config, "POST",
    "/zones/" .. lactssl.encoding.url_path_escape(zone_id) .. "/recordsets", nil, {
      name = host,
      zoneId = zone_id,
      type = "TXT",
      ttl = TTL,
      records = { { text = value } },
    })
  if err then return nil, err end
  if not response.ok then
    return nil, "vinyldns create record set failed: " .. describe(response)
  end
  return true
end

local function update_record_set(config, record_set)
  local zone_id = tostring(record_set.zoneId or "")
  local response, err = call(config, "PUT",
    "/zones/" .. lactssl.encoding.url_path_escape(zone_id)
      .. "/recordsets/" .. lactssl.encoding.url_path_escape(tostring(record_set.id or "")),
    nil, record_set)
  if err then return nil, err end
  if not response.ok then
    return nil, "vinyldns update record set failed: " .. describe(response)
  end
  return true
end

local function delete_record_set(config, record_set)
  local zone_id = tostring(record_set.zoneId or "")
  local response, err = call(config, "DELETE",
    "/zones/" .. lactssl.encoding.url_path_escape(zone_id)
      .. "/recordsets/" .. lactssl.encoding.url_path_escape(tostring(record_set.id or "")), nil, nil)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "vinyldns delete record set failed: " .. describe(response)
  end
  return true
end

local function host_of(fqdn, zone)
  local suffix = "." .. zone
  if lactssl.util.has_suffix(fqdn, suffix) then
    return string.sub(fqdn, 1, #fqdn - #suffix)
  end
  return fqdn
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone_name = find_zone(fqdn)
  local value = record_value(config, challenge.value)

  local zone, zoneErr = get_zone(config, zone_name .. ".")
  if not zone then return nil, zoneErr end
  local zone_id = tostring(zone.id)
  local host = host_of(fqdn, zone_name)

  local record_set, findErr = find_record_set(config, zone_id, host)
  if findErr then return nil, findErr end

  if not record_set then
    return create_record_set(config, zone_id, host, value)
  end

  for _, text in ipairs(record_texts(record_set)) do
    if text == value then return true end
  end

  local records = copy_records(record_set)
  records[#records + 1] = { text = value }
  record_set.records = records
  record_set.ttl = TTL
  return update_record_set(config, record_set)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone_name = find_zone(fqdn)
  local value = record_value(config, challenge.value)

  local zone, zoneErr = get_zone(config, zone_name .. ".")
  if not zone then
    if string.find(zoneErr or "", "zone not found", 1, true) then return true end
    return nil, zoneErr
  end
  local zone_id = tostring(zone.id)
  local host = host_of(fqdn, zone_name)

  local record_set, findErr = find_record_set(config, zone_id, host)
  if findErr then return nil, findErr end
  if not record_set then
    lactssl.log.debug("vinyldns: record set already absent for " .. fqdn)
    return true
  end

  local records = {}
  local removed = false
  for _, record in ipairs(copy_records(record_set)) do
    if tostring(record.text or "") == value then
      removed = true
    else
      records[#records + 1] = record
    end
  end
  if not removed then
    lactssl.log.debug("vinyldns: no matching TXT record for " .. fqdn)
    return true
  end
  if #records == 0 then
    return delete_record_set(config, record_set)
  end
  record_set.records = records
  record_set.ttl = TTL
  return update_record_set(config, record_set)
end

return plugin
