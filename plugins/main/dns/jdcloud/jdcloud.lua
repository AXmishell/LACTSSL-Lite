-- lactssl-plugin-files: {"i18n.json":"14784ca5b8fde63ad1099b94cd8fc615c7a354985ecbc28c61929d95873d8dfa","plugin.json":"0d8b96c9eddbcf1962c948da4931acbac7bf9bcefe1151dd4eb94197cff81893"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "jdcloud",
  name = "JD Cloud",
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
            key = "access_key_secret",
            label = "",
            label_key = "meta.field.access_key_secret.label",
            required = true,
            secret = true,
            type = "password",
          },
          {
            default = "cn-north-1",
            key = "region_id",
            label = "",
            label_key = "meta.field.region_id.label",
            placeholder_key = "meta.field.region_id.placeholder.jdcloud",
            type = "text",
          },
        },
        id = "jdcloud",
        name = "JD Cloud",
      },
    },
  },
}

local host = "domainservice.jdcloud-api.com"
local service = "domainservice"
local ttl = 120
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
  return lactssl.util.truncate_utf8(text, 300)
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

local function subdomain(fqdn, zone)
  local name = lower(unfqdn(fqdn))
  local target = lower(unfqdn(zone))
  if name == target then
    return nil, "no subdomain because the domain and the zone are identical: " .. name
  end
  local suffix = "." .. target
  if string.sub(name, -#suffix) ~= suffix then
    return nil, name .. " is not a subdomain of " .. target
  end
  return string.sub(name, 1, #name - #suffix)
end

local function check_credentials(ctx)
  local config = ctx.config or {}
  if lactssl.cfg.string(config, "access_key_id", "") == "" then
    return nil, "jdcloud access key ID is required"
  end
  if lactssl.cfg.string(config, "access_key_secret", "") == "" then
    return nil, "jdcloud access key secret is required"
  end
  return true
end

local function region(ctx)
  local value = lactssl.cfg.string(ctx.config or {}, "region_id", "cn-north-1")
  if value == "" then value = "cn-north-1" end
  return value
end

local function encode_query(pairs)
  local parts = {}
  for _, pair in ipairs(pairs) do
    parts[#parts + 1] = lactssl.encoding.url_encode(tostring(pair[1]))
      .. "=" .. lactssl.encoding.url_encode(tostring(pair[2]))
  end
  return (string.gsub(table.concat(parts, "&"), "%+", "%%20"))
end

local function sign_headers(ctx, method, path, raw_query, body)
  local config = ctx.config or {}
  local access_key = lactssl.cfg.string(config, "access_key_id", "")
  local secret = lactssl.cfg.string(config, "access_key_secret", "")
  local region_id = region(ctx)

  local now = lactssl.time.now()
  local timestamp = lactssl.time.format_utc(now, "20060102T150405Z")
  local short_date = lactssl.time.format_utc(now, "20060102")
  local nonce = lactssl.crypto.random_hex(16)

  local canonical_headers = "content-type:application/json\n"
    .. "host:" .. host .. "\n"
    .. "x-jdcloud-date:" .. timestamp .. "\n"
    .. "x-jdcloud-nonce:" .. nonce
  local signed_headers = "content-type;host;x-jdcloud-date;x-jdcloud-nonce"
  local body_hash = lactssl.crypto.sha256(body or "")
  local canonical_request = method .. "\n" .. path .. "\n" .. raw_query
    .. "\n" .. canonical_headers .. "\n\n" .. signed_headers .. "\n" .. body_hash

  local scope = short_date .. "/" .. region_id .. "/" .. service .. "/jdcloud2_request"
  local string_to_sign = "JDCLOUD2-HMAC-SHA256\n" .. timestamp .. "\n" .. scope
    .. "\n" .. lactssl.crypto.sha256(canonical_request)

  local k_date = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256("JDCLOUD2" .. secret, short_date))
  local k_region = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(k_date, region_id))
  local k_service = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(k_region, service))
  local k_signing = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(k_service, "jdcloud2_request"))
  local signature = lactssl.crypto.hmac_sha256(k_signing, string_to_sign)

  return {
    ["Content-Type"] = "application/json",
    ["x-jdcloud-date"] = timestamp,
    ["x-jdcloud-nonce"] = nonce,
    ["Authorization"] = "JDCLOUD2-HMAC-SHA256 Credential=" .. access_key .. "/" .. scope
      .. ", SignedHeaders=" .. signed_headers .. ", Signature=" .. signature,
  }
end

local function call(ctx, method, path, raw_query, payload)
  local body = ""
  local json_body = false
  if payload ~= nil then
    body = lactssl.json.encode(payload)
    json_body = true
  end

  local headers = sign_headers(ctx, method, path, raw_query, body)
  local url = "https://" .. host .. "/v2" .. path
  if raw_query ~= "" then url = url .. "?" .. raw_query end

  local options = {
    method = method,
    url = url,
    headers = headers,
    body = body,
    content_type = "application/json",
    timeout_ms = 30000,
  }
  if not json_body then options.body = "" end
  return lactssl.http.request(options)
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "jdcloud " .. action .. " returned invalid JSON"
  end
  return data
end

local function find_domain(ctx, zone)
  local page = 1
  while page <= 20 do
    local query = encode_query({
      { "domainName", zone },
      { "pageNumber", tostring(page) },
      { "pageSize", "100" },
    })
    local response, err = call(ctx, "GET",
      "/regions/" .. lactssl.encoding.url_path_escape(region(ctx)) .. "/domain",
      query, nil)
    if err then return nil, err end
    if not response.ok then
      return nil, "jdcloud describe domains failed: " .. describe(response)
    end
    local data, decodeErr = decode(response, "describe domains")
    if decodeErr then return nil, decodeErr end
    local result = data.result or {}
    local items = result.dataList
    if type(items) ~= "table" then break end
    for _, item in ipairs(items) do
      if lower(unfqdn(tostring(item.domainName or ""))) == zone then
        return item
      end
    end
    if tonumber(result.totalPage or 0) <= page or #items == 0 then break end
    page = page + 1
  end
  return nil, "jdcloud zone not found: " .. zone
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local zone = find_zone(fqdn)

  local name, subErr = subdomain(fqdn, zone)
  if not name then return nil, "jdcloud: " .. subErr end

  local domain, domainErr = find_domain(ctx, zone)
  if not domain then return nil, domainErr end
  local domain_id = tostring(domain.id)
  if domain_id == "" then return nil, "jdcloud domain is missing id" end

  local region_id = region(ctx)
  local response, err = call(ctx, "POST",
    "/regions/" .. lactssl.encoding.url_path_escape(region_id)
      .. "/domain/" .. lactssl.encoding.url_path_escape(domain_id) .. "/ResourceRecord",
    "", {
      regionId = region_id,
      domainId = domain_id,
      req = {
        hostRecord = name,
        hostValue = challenge.value,
        ttl = ttl,
        type = "TXT",
        viewValue = -1,
      },
    })
  if err then return nil, err end
  if not response.ok then
    return nil, "jdcloud create resource record failed: " .. describe(response)
  end
  return true
end

local function list_records(ctx, region_id, domain_id, search)
  local page = 1
  local out = {}
  while page <= 20 do
    local query = encode_query({
      { "pageNumber", tostring(page) },
      { "pageSize", "100" },
      { "search", search },
    })
    local response, err = call(ctx, "GET",
      "/regions/" .. lactssl.encoding.url_path_escape(region_id)
        .. "/domain/" .. lactssl.encoding.url_path_escape(domain_id) .. "/ResourceRecord",
      query, nil)
    if err then return nil, err end
    if not response.ok then
      return nil, "jdcloud describe resource records failed: " .. describe(response)
    end
    local data, decodeErr = decode(response, "describe resource records")
    if decodeErr then return nil, decodeErr end
    local result = data.result or {}
    local items = result.dataList
    if type(items) ~= "table" then break end
    for _, item in ipairs(items) do out[#out + 1] = item end
    if tonumber(result.totalPage or 0) <= page or #items == 0 then break end
    page = page + 1
  end
  return out
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local zone = find_zone(fqdn)

  local name, subErr = subdomain(fqdn, zone)
  if not name then return nil, "jdcloud: " .. subErr end

  local domain, domainErr = find_domain(ctx, zone)
  if not domain then
    local text = lower(tostring(domainErr))
    if string.find(text, "zone not found", 1, true) then return true end
    return nil, domainErr
  end
  local domain_id = tostring(domain.id)
  if domain_id == "" then return nil, "jdcloud domain is missing id" end
  local region_id = region(ctx)

  local records, listErr = list_records(ctx, region_id, domain_id, name)
  if not records then return nil, listErr end

  local removed = false
  for _, record in ipairs(records) do
    if record.id ~= nil
      and lower(tostring(record.type or "")) == "txt"
      and tostring(record.hostRecord or "") == name
      and tostring(record.hostValue or "") == challenge.value then
      local response, err = call(ctx, "DELETE",
        "/regions/" .. lactssl.encoding.url_path_escape(region_id)
          .. "/domain/" .. lactssl.encoding.url_path_escape(domain_id)
          .. "/ResourceRecord/" .. lactssl.encoding.url_path_escape(tostring(record.id)),
        "", nil)
      if err then return nil, err end
      if response.status ~= 404 and not response.ok then
        return nil, "jdcloud delete resource record failed: " .. describe(response)
      end
      removed = true
    end
  end

  return true
end

return plugin
