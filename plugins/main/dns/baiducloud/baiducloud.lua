-- lactssl-plugin-files: {"i18n.json":"0582544d684bbff438ed0cee57ac8e3a96a154ed5d97698940ed1639eca88ca2","plugin.json":"0279787b8fe2930780af87f26fa004a786abc3f1ecaf87641291e8b047467e27"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "baiducloud",
  name = "Baidu AI Cloud DNS",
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
        },
        id = "baiducloud",
        name = "Baidu AI Cloud DNS",
      },
    },
  },
}

local host = "dns.baidubce.com"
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
  return string.lower(unfqdn(value))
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
          local owner = lower(tostring(record.name))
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
  if access_key == "" then return nil, "baiducloud access_key_id is required" end
  if secret == "" then return nil, "baiducloud secret_access_key is required" end
  return access_key, secret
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

local function sign(ctx, method, path, query, body, content_type)
  local access_key, secret = credentials(ctx)
  if not access_key then return nil, secret end

  local date = lactssl.time.format_utc(lactssl.time.now(), "2006-01-02T15:04:05Z")
  local canonical_uri = "/" .. lactssl.encoding.rfc3986_encode(string.gsub(path, "^/+", ""), false)
  local sign_key_info = "bce-auth-v1/" .. access_key .. "/" .. date .. "/1800"
  local sign_key = lactssl.crypto.hmac_sha256(secret, sign_key_info)

  local headers = {
    "content-type:" .. lactssl.encoding.rfc3986_encode(content_type, true),
    "host:" .. lactssl.encoding.rfc3986_encode(host, true),
    "x-bce-date:" .. lactssl.encoding.rfc3986_encode(date, true),
  }
  local signed_headers = { "content-type", "host", "x-bce-date" }
  if body and #body > 0 then
    headers[#headers + 1] = "content-length:" .. lactssl.encoding.rfc3986_encode(tostring(#body), true)
    signed_headers[#signed_headers + 1] = "content-length"
  end
  table.sort(headers)
  table.sort(signed_headers)

  local canonical_request = table.concat({
    method,
    canonical_uri,
    query or "",
    table.concat(headers, "\n"),
  }, "\n")
  local signature = lactssl.crypto.hmac_sha256(sign_key, canonical_request)
  local authorization = sign_key_info .. "/" .. table.concat(signed_headers, ";") .. "/" .. signature

  return {
    ["x-bce-date"] = date,
    ["Authorization"] = authorization,
    ["Content-Type"] = content_type,
  }, nil
end

local function call(ctx, method, path, query, payload)
  local body = ""
  local content_type = "application/json;charset=utf-8"
  if payload ~= nil then
    body = lactssl.json.encode(payload)
  end
  local query_string = encode_query(query or {})
  local headers, signErr = sign(ctx, method, path, query_string, body, content_type)
  if not headers then return nil, signErr end

  local url = "https://" .. host .. path
  if query_string ~= "" then url = url .. "?" .. query_string end
  local options = {
    method = method,
    url = url,
    headers = headers,
    content_type = content_type,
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

local function record_name(fqdn, zone)
  if fqdn == zone then return "@" end
  local suffix = "." .. zone
  if lactssl.util.has_suffix(fqdn, suffix) then
    return string.sub(fqdn, 1, #fqdn - #suffix)
  end
  return nil
end

local function list_records(ctx, zone)
  local records = {}
  local marker = ""
  local pages = 0
  while pages < 100 do
    local query = { maxKeys = "1000" }
    if marker ~= "" then query.marker = marker end
    local response, err = call(ctx, "GET", "/v1/dns/zone/" .. lactssl.encoding.url_path_escape(zone) .. "/record", query, nil)
    if err then return nil, err end
    if not response.ok then
      return nil, "baiducloud list records failed: " .. describe(response)
    end
    local data = lactssl.json.decode(response.body or "")
    if type(data) ~= "table" then return nil, "baiducloud list records returned invalid JSON" end
    for _, record in ipairs(data.records or {}) do
      if type(record) == "table" then records[#records + 1] = record end
    end
    if not data.isTruncated or trim(data.nextMarker or "") == "" then break end
    marker = trim(data.nextMarker)
    pages = pages + 1
  end
  return records
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)
  if zone == "" then return nil, "baiducloud could not determine the zone for " .. fqdn end
  local rr = record_name(fqdn, zone)
  if not rr then return nil, "baiducloud could not extract a record name for " .. fqdn end

  local records, listErr = list_records(ctx, zone)
  if not records then return nil, listErr end
  for _, record in ipairs(records) do
    if trim(record.rr) == rr and string.upper(trim(record.type or "")) == "TXT"
      and same_value(record.value, challenge.value) then
      return true
    end
  end

  local response, err = call(ctx, "POST",
    "/v1/dns/zone/" .. lactssl.encoding.url_path_escape(zone) .. "/record",
    { clientToken = "" },
    { rr = rr, type = "TXT", value = challenge.value, ttl = ttl, description = "lactssl" })
  if err then return nil, err end
  if not response.ok then
    return nil, "baiducloud create record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)
  if zone == "" then return nil, "baiducloud could not determine the zone for " .. fqdn end
  local rr = record_name(fqdn, zone)
  if not rr then return nil, "baiducloud could not extract a record name for " .. fqdn end

  local records, listErr = list_records(ctx, zone)
  if not records then return nil, listErr end
  for _, record in ipairs(records) do
    if trim(record.rr) == rr and string.upper(trim(record.type or "")) == "TXT"
      and same_value(record.value, challenge.value) then
      local id = trim(record.id or "")
      if id ~= "" then
        local response, err = call(ctx, "DELETE",
          "/v1/dns/zone/" .. lactssl.encoding.url_path_escape(zone) .. "/record/" .. lactssl.encoding.url_path_escape(id),
          { clientToken = "" }, nil)
        if err then return nil, err end
        if not response.ok and response.status ~= 404 then
          return nil, "baiducloud delete record failed: " .. describe(response)
        end
      end
    end
  end
  return true
end

return plugin
