-- lactssl-plugin-files: {"i18n.json":"f25e3efcc4a60ddf3310fdf73fe5de4e6b8370300c43c061c11a0ff648d9c0b4","plugin.json":"6ee9dd3697e524f028ad8d0ec0a455c574030f421f0756c093638196d1d46699"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "huaweicloud",
  name = "Huawei Cloud DNS",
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
            key = "access_key_id",
            label = "",
            label_key = "meta.field.access_key_id.label",
            placeholder_key = "meta.field.access_key_id.placeholder",
            required = true,
            type = "text",
          },
          {
            key = "secret_access_key",
            label = "",
            label_key = "meta.field.secret_access_key.label",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "region",
            label = "",
            label_key = "meta.field.region.label",
            placeholder_key = "meta.field.region.placeholder.huaweicloud",
            required = true,
            type = "text",
          },
        },
        id = "huaweicloud",
        name = "Huawei Cloud DNS",
      },
    },
  },
}

local ttl = 300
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
  local region = trim(lactssl.cfg.string(config, "region", ""))
  if access_key == "" then return nil, "huaweicloud access_key_id is required" end
  if secret == "" then return nil, "huaweicloud secret_access_key is required" end
  if region == "" then return nil, "huaweicloud region is required" end
  return access_key, secret, region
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

local function sign(ctx, method, path, query, body)
  local access_key, secret, region = credentials(ctx)
  if not access_key then return nil, secret end
  local host = "dns." .. region .. ".myhuaweicloud.com"
  local date = lactssl.time.format_utc(lactssl.time.now(), "20060102T150405Z")
  local content_type = "application/json"

  local canonical_uri = lactssl.encoding.rfc3986_encode(path, false)
  if string.sub(canonical_uri, -1) ~= "/" then canonical_uri = canonical_uri .. "/" end
  local canonical_headers = "content-type:" .. content_type .. "\n"
    .. "host:" .. host .. "\n"
    .. "x-sdk-date:" .. date .. "\n"
  local signed_headers = "content-type;host;x-sdk-date"
  local canonical = table.concat({
    method,
    canonical_uri,
    query or "",
    canonical_headers,
    signed_headers,
    lactssl.crypto.sha256(body or ""),
  }, "\n")
  local string_to_sign = "SDK-HMAC-SHA256\n" .. date .. "\n" .. lactssl.crypto.sha256(canonical)
  local signature = lactssl.crypto.hmac_sha256(secret, string_to_sign)
  return {
    host = host,
    headers = {
      ["Content-Type"] = content_type,
      ["X-Sdk-Date"] = date,
      ["Authorization"] = "SDK-HMAC-SHA256 Access=" .. access_key
        .. ", SignedHeaders=" .. signed_headers .. ", Signature=" .. signature,
    },
  }, nil
end

local function call(ctx, method, path, query, payload)
  local body = ""
  if payload ~= nil then body = lactssl.json.encode(payload) end
  local query_string = encode_query(query or {})
  local signed, signErr = sign(ctx, method, path, query_string, body)
  if not signed then return nil, signErr end

  local url = "https://" .. signed.host .. path
  if query_string ~= "" then url = url .. "?" .. query_string end
  local options = {
    method = method,
    url = url,
    headers = signed.headers,
    content_type = "application/json",
    timeout_ms = 30000,
  }
  if body ~= "" then options.body = body end
  return lactssl.http.request(options)
end

local function describe(response)
  local body = trim(response and response.body or "")
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  local data = lactssl.json.decode(body)
  if type(data) == "table" and (data.code or data.message) then
    return tostring(data.code or "error") .. ": " .. tostring(data.message or "")
  end
  return lactssl.util.truncate_utf8(body, 300)
end

local function same_value(actual, expected)
  actual = tostring(actual or "")
  return actual == expected or actual == '"' .. expected .. '"'
end

local function quote(value)
  return '"' .. tostring(value or "") .. '"'
end

local function find_zone_id(ctx, auth_zone)
  local offset = 0
  local limit = 500
  local pages = 0
  while pages < 100 do
    local response, err = call(ctx, "GET", "/v2/zones", {
      type = "public",
      limit = tostring(limit),
      offset = tostring(offset),
    }, nil)
    if err then return nil, err end
    if not response.ok then
      return nil, "huaweicloud list zones failed: " .. describe(response)
    end
    local data = lactssl.json.decode(response.body or "")
    if type(data) ~= "table" then return nil, "huaweicloud list zones returned invalid JSON" end
    local zones = data.zones or {}
    for _, zone in ipairs(zones) do
      if type(zone) == "table" and lower(unfqdn(zone.name)) == auth_zone then
        return tostring(zone.id or "")
      end
    end
    local total = tonumber((data.metadata or {}).total_count or 0) or 0
    offset = offset + #zones
    if #zones == 0 or offset >= total then break end
    pages = pages + 1
  end
  return nil, "huaweicloud could not find a public zone for " .. auth_zone
end

local function list_record_sets(ctx, zone_id, fqdn)
  local response, err = call(ctx, "GET", "/v2/zones/" .. lactssl.encoding.url_path_escape(zone_id) .. "/recordsets", {
    name = fqdn,
    limit = "500",
  }, nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "huaweicloud list record sets failed: " .. describe(response)
  end
  local data = lactssl.json.decode(response.body or "")
  if type(data) ~= "table" then return nil, "huaweicloud list record sets returned invalid JSON" end
  local out = {}
  for _, item in ipairs(data.recordsets or {}) do
    if type(item) == "table" then out[#out + 1] = item end
  end
  return out
end

local function find_txt_set(ctx, zone_id, fqdn)
  local sets, err = list_record_sets(ctx, zone_id, fqdn)
  if not sets then return nil, err end
  for _, item in ipairs(sets) do
    if string.upper(trim(item.type or "")) == "TXT" and lower(item.name) == fqdn then
      return item
    end
  end
  return nil
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local auth_zone = find_zone(unfqdn(fqdn))
  if auth_zone == "" then return nil, "huaweicloud could not determine the zone for " .. fqdn end

  local zone_id, zoneErr = find_zone_id(ctx, auth_zone)
  if not zone_id or zone_id == "" then
    return nil, zoneErr or ("huaweicloud could not resolve the zone id for " .. auth_zone)
  end

  local existing, findErr = find_txt_set(ctx, zone_id, fqdn)
  if findErr then return nil, findErr end
  if existing then
    local records = {}
    for _, value in ipairs(existing.records or {}) do
      records[#records + 1] = tostring(value)
      if same_value(value, challenge.value) then return true end
    end
    records[#records + 1] = quote(challenge.value)
    local response, err = call(ctx, "PUT",
      "/v2/zones/" .. lactssl.encoding.url_path_escape(zone_id) .. "/recordsets/" .. lactssl.encoding.url_path_escape(tostring(existing.id or "")),
      nil,
      {
        name = fqdn,
        description = existing.description or "Managed by LACTSSL-Lite",
        type = "TXT",
        ttl = tonumber(existing.ttl or ttl) or ttl,
        records = lactssl.json.array(records),
      })
    if err then return nil, err end
    if not response.ok then
      return nil, "huaweicloud update record set failed: " .. describe(response)
    end
    return true
  end

  local response, err = call(ctx, "POST",
    "/v2/zones/" .. lactssl.encoding.url_path_escape(zone_id) .. "/recordsets",
    nil,
    {
      name = fqdn,
      description = "Added TXT record for ACME dns-01 challenge using LACTSSL-Lite",
      type = "TXT",
      ttl = ttl,
      records = lactssl.json.array({ quote(challenge.value) }),
    })
  if err then return nil, err end
  if not response.ok then
    return nil, "huaweicloud create record set failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local auth_zone = find_zone(unfqdn(fqdn))
  if auth_zone == "" then return nil, "huaweicloud could not determine the zone for " .. fqdn end

  local zone_id, zoneErr = find_zone_id(ctx, auth_zone)
  if not zone_id or zone_id == "" then
    return nil, zoneErr or ("huaweicloud could not resolve the zone id for " .. auth_zone)
  end

  local existing, findErr = find_txt_set(ctx, zone_id, fqdn)
  if findErr then return nil, findErr end
  if not existing then return true end

  local remaining = {}
  local removed = false
  for _, value in ipairs(existing.records or {}) do
    if same_value(value, challenge.value) then
      removed = true
    else
      remaining[#remaining + 1] = tostring(value)
    end
  end
  if not removed then return true end

  local base = "/v2/zones/" .. lactssl.encoding.url_path_escape(zone_id) .. "/recordsets/"
    .. lactssl.encoding.url_path_escape(tostring(existing.id or ""))
  local response, err
  if #remaining == 0 then
    response, err = call(ctx, "DELETE", base, nil, nil)
  else
    response, err = call(ctx, "PUT", base, nil, {
      name = fqdn,
      description = existing.description or "Managed by LACTSSL-Lite",
      type = "TXT",
      ttl = tonumber(existing.ttl or ttl) or ttl,
      records = lactssl.json.array(remaining),
    })
  end
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "huaweicloud remove record set failed: " .. describe(response)
  end
  return true
end

return plugin
