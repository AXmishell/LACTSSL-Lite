-- lactssl-plugin-files: {"i18n.json":"da242c919b5a95cde484165a73ea0f710fde10ea6ef79e92d1d3accae0f3eb60","plugin.json":"ef5e8ea0334d6fb14599cf54d70aad268eed9a30f8dc34d64efcf72654afde3e"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "myra",
  name = "Myra",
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
            key = "myra_api_key",
            label = "API key",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "myra_api_secret",
            label = "API secret",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "myra",
        name = "Myra",
      },
    },
  },
}

local base_url = "https://apiv2.myracloud.com"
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
  if lactssl.cfg.string(config, "myra_api_key", "") == "" then
    return nil, "myra API key is required"
  end
  if lactssl.cfg.string(config, "myra_api_secret", "") == "" then
    return nil, "myra API secret is required"
  end
  return true
end

local function encode_query(pairs)
  local parts = {}
  for _, pair in ipairs(pairs) do
    parts[#parts + 1] = lactssl.encoding.url_encode(tostring(pair[1]))
      .. "=" .. lactssl.encoding.url_encode(tostring(pair[2]))
  end
  return table.concat(parts, "&")
end

local function sign_headers(ctx, method, path, raw_query, body)
  local config = ctx.config or {}
  local api_key = lactssl.cfg.string(config, "myra_api_key", "")
  local secret = lactssl.cfg.string(config, "myra_api_secret", "")

  local date = lactssl.time.format(lactssl.time.now(), "2006-01-02T15:04:05Z07:00")
  local date_key = lactssl.crypto.hmac_sha256("MYRA" .. secret, date)
  local signing_key = lactssl.crypto.hmac_sha256(date_key, "myra-api-request")

  local signing_path = path
  if raw_query ~= "" then signing_path = signing_path .. "?" .. raw_query end

  local signing_string = lactssl.crypto.md5(body or "") .. "#"
    .. string.upper(method) .. "#" .. signing_path .. "#application/json#" .. date
  local signature = lactssl.crypto.hmac_sha512_base64(signing_key, signing_string)

  return {
    ["Authorization"] = "MYRA " .. api_key .. ":" .. signature,
    ["Content-Type"] = "application/json",
    ["Date"] = date,
  }
end

local function call(ctx, method, path, raw_query, payload)
  local body = ""
  if payload ~= nil then body = lactssl.json.encode(payload) end
  return lactssl.http.request({
    method = method,
    url = base_url .. path .. (raw_query ~= "" and ("?" .. raw_query) or ""),
    headers = sign_headers(ctx, method, path, raw_query, body),
    body = body,
    content_type = "application/json",
    timeout_ms = 30000,
  })
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "myra " .. action .. " returned invalid JSON"
  end
  if data.error then
    local message = tostring(data.errorMessage or data.message or "Myra API error")
    local violations = data.violationList
    if type(violations) == "table" then
      for _, violation in ipairs(violations) do
        local property = tostring(violation.propertypath or violation.path or "")
        local detail = tostring(violation.message or "")
        if property ~= "" then message = message .. " " .. property .. ": " .. detail
        elseif detail ~= "" then message = message .. " " .. detail end
      end
    end
    return nil, "myra " .. action .. " failed: " .. message
  end
  return data
end

local function data_items(data)
  local items = data and data.data
  if type(items) ~= "table" then return {} end
  return items
end

local function list_domains(ctx, search)
  local pairs = { { "pageSize", "100" } }
  if search ~= nil and search ~= "" then pairs[#pairs + 1] = { "search", search } end
  local response, err = call(ctx, "GET", "/domains", encode_query(pairs), nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "myra list domains failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list domains")
  if decodeErr then return nil, decodeErr end
  return data_items(data)
end

local function find_domain(ctx, zone)
  local searches = { zone, "" }
  for _, search in ipairs(searches) do
    local domains, err = list_domains(ctx, search)
    if not domains then return nil, err end

    local best = nil
    local bestName = nil
    for _, domain in ipairs(domains) do
      local name = lower(unfqdn(tostring(domain.name or "")))
      if name ~= "" and zone_is_suffix(name, lower(unfqdn(zone))) then
        if bestName == nil or #name > #bestName then
          best = domain
          bestName = name
        end
      end
    end
    if best then return best, bestName end
  end
  return nil, "myra no domain found for " .. zone
end

local function list_records(ctx, domain_id, search)
  local pairs = { { "pageSize", "100" } }
  if search ~= nil and search ~= "" then pairs[#pairs + 1] = { "search", search } end
  local response, err = call(ctx, "GET",
    "/domain/" .. lactssl.encoding.url_path_escape(tostring(domain_id)) .. "/dns-records",
    encode_query(pairs), nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "myra list DNS records failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list DNS records")
  if decodeErr then return nil, decodeErr end
  return data_items(data)
end

local function find_record(ctx, domain_id, name, fqdn, value)
  local searches = { fqdn, name, "" }
  for _, search in ipairs(searches) do
    local records, err = list_records(ctx, domain_id, search)
    if err then return nil, err end
    for _, record in ipairs(records) do
      local record_name = lower(unfqdn(tostring(record.name or "")))
      if lower(tostring(record.recordType or "")) == "txt"
        and (record_name == lower(unfqdn(fqdn)) or record_name == lower(unfqdn(name)))
        and tostring(record.value or "") == value then
        return record
      end
    end
  end
  return nil
end

local function get_record(ctx, domain_id, record_id)
  local response, err = call(ctx, "GET",
    "/domain/" .. lactssl.encoding.url_path_escape(tostring(domain_id))
      .. "/dns-records/" .. lactssl.encoding.url_path_escape(tostring(record_id)),
    "", nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "myra get DNS record failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "get DNS record")
  if decodeErr then return nil, decodeErr end
  local items = data_items(data)
  return items[1]
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local zone = find_zone(fqdn)

  local domain, domainName = find_domain(ctx, zone)
  if not domain then return nil, domainName end
  if domain.id == nil then return nil, "myra domain is missing id" end

  local name, subErr = subdomain(fqdn, domainName or zone)
  if not name then return nil, "myra: " .. subErr end

  local response, err = call(ctx, "POST",
    "/domain/" .. lactssl.encoding.url_path_escape(tostring(domain.id)) .. "/dns-records",
    "", {
      name = name,
      value = challenge.value,
      recordType = "TXT",
      active = true,
      enabled = true,
      ttl = ttl,
    })
  if err then return nil, err end
  if not response.ok then
    return nil, "myra create DNS record failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "create DNS record")
  if decodeErr then return nil, decodeErr end
  if #data_items(data) == 0 then
    return nil, "myra create DNS record returned no record"
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local zone = find_zone(fqdn)

  local domain, domainName = find_domain(ctx, zone)
  if not domain then
    local text = lower(tostring(domainName))
    if string.find(text, "no domain found", 1, true) then return true end
    return nil, domainName
  end
  if domain.id == nil then return nil, "myra domain is missing id" end

  local name, subErr = subdomain(fqdn, domainName or zone)
  if not name then return nil, "myra: " .. subErr end

  local record, findErr = find_record(ctx, domain.id, name, fqdn, challenge.value)
  if findErr then return nil, findErr end
  if not record then return true end
  if record.id == nil then return nil, "myra DNS record is missing id" end

  if record.modified == nil then
    local full, getErr = get_record(ctx, domain.id, record.id)
    if getErr then return nil, getErr end
    if not full then return true end
    record = full
  end
  if record.modified == nil then
    return nil, "myra DNS record is missing modified timestamp"
  end

  -- Myra uses optimistic locking: deletes must carry id + modified. This is
  -- the same payload lego builds from the record fetched before deletion.
  local response, err = call(ctx, "DELETE",
    "/domain/" .. lactssl.encoding.url_path_escape(tostring(domain.id))
      .. "/dns-records/" .. lactssl.encoding.url_path_escape(tostring(record.id)),
    "", {
      id = record.id,
      modified = record.modified,
      name = "",
      value = "",
      recordType = "",
      active = false,
      enabled = false,
      ttl = 0,
    })
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "myra delete DNS record failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "delete DNS record")
  if decodeErr then return nil, decodeErr end
  return true
end

return plugin
