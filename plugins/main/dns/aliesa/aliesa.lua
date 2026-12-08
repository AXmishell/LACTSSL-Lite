-- lactssl-plugin-files: {"i18n.json":"174afd9e6ef9ad3344edbdc3b770c94dc192652d0857440c0d1daef411d9e607","plugin.json":"c8decee179d2a4ce074ad8f3b1ced8b881786305aa1d39eb89c601004f42377f"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "aliesa",
  name = "Alibaba Cloud ESA",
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
            default = "cn-hangzhou",
            key = "region_id",
            label = "",
            label_key = "meta.field.region_id.label",
            placeholder_key = "meta.field.region_id.placeholder",
            type = "text",
          },
        },
        id = "aliesa",
        name = "Alibaba Cloud ESA",
      },
    },
  },
}

local api_version = "2024-09-10"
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

local function describe_error(err)
  local text = trim(err or "")
  if text == "" then return "unknown error" end
  return lactssl.util.truncate_utf8(text, 300)
end

local function as_list(value)
  if type(value) ~= "table" then return {} end
  if value[1] ~= nil then return value end
  if next(value) == nil then return {} end
  return { value }
end

local function same_value(actual, expected)
  actual = tostring(actual or "")
  return actual == expected or actual == '"' .. expected .. '"'
end

local function value_of(record)
  local data = record and record.Data
  if type(data) == "table" then
    return tostring(data.Value or data.value or "")
  end
  return tostring(data or "")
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

local function endpoint(ctx)
  local region = trim(lactssl.cfg.string(ctx.config or {}, "region_id", "cn-hangzhou"))
  if region == "" then region = "cn-hangzhou" end
  return "https://esa." .. region .. ".aliyuncs.com"
end

local function aliyun_call(access_key, secret, endpoint, action, version, params)
  local function escape(value)
    return lactssl.encoding.rfc3986_encode(tostring(value), true)
  end
  local values = {
    AccessKeyId = access_key,
    Action = action,
    Format = "JSON",
    SignatureMethod = "HMAC-SHA1",
    SignatureNonce = lactssl.crypto.random_hex(16),
    SignatureVersion = "1.0",
    Timestamp = lactssl.time.format_utc(lactssl.time.now(), "2006-01-02T15:04:05Z"),
    Version = version,
  }
  for key, value in pairs(params or {}) do
    if value ~= nil and tostring(value) ~= "" then
      values[key] = tostring(value)
    end
  end
  local keys = {}
  for key in pairs(values) do keys[#keys + 1] = key end
  table.sort(keys)
  local parts = {}
  for _, key in ipairs(keys) do
    parts[#parts + 1] = escape(key) .. "=" .. escape(values[key])
  end
  local canonical = table.concat(parts, "&")
  local signature = lactssl.crypto.hmac_sha1_base64(secret .. "&", "GET&%2F&" .. escape(canonical))
  local url = string.gsub(endpoint, "/+$", "") .. "/?" .. canonical .. "&Signature=" .. escape(signature)
  local response, err = lactssl.http.request({
    method = "GET",
    url = url,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local body = tostring(response and response.body or "")
  local data, decode_err = lactssl.json.decode(body)
  if decode_err or type(data) ~= "table" then
    return nil, "invalid JSON response: " .. lactssl.util.truncate_utf8(body, 300)
  end
  if data.Code and data.Message then
    return nil, tostring(data.Code) .. ": " .. tostring(data.Message)
  end
  if not response.ok then
    return nil, "HTTP " .. tostring(response.status) .. ": " .. lactssl.util.truncate_utf8(body, 300)
  end
  return data
end

local function call(ctx, action, params)
  local config = ctx.config or {}
  local access_key = trim(lactssl.cfg.string(config, "access_key_id", ""))
  local secret = trim(lactssl.cfg.string(config, "access_key_secret", ""))
  if access_key == "" or secret == "" then
    return nil, "aliesa access_key_id and access_key_secret are required"
  end
  local data, err = aliyun_call(access_key, secret, endpoint(ctx), action, api_version, params or {})
  if err then return nil, "aliesa " .. action .. " failed: " .. describe_error(err) end
  if type(data) ~= "table" then
    return nil, "aliesa " .. action .. " returned an invalid response"
  end
  return data
end

local function find_site(ctx, fqdn)
  local zone = find_zone(fqdn)
  if zone == "" then return nil, "aliesa could not determine the zone for " .. fqdn end

  local page = 1
  local page_size = 500
  local best_name, best_id
  while true do
    local result, err = call(ctx, "ListSites", {
      SiteName = zone,
      SiteSearchType = "suffix",
      PageNumber = tostring(page),
      PageSize = tostring(page_size),
    })
    if not result then return nil, err end

    for _, site in ipairs(as_list(result.Sites)) do
      if type(site) == "table" then
        local name = lower(site.SiteName)
        if name ~= "" and zone_is_suffix(name, fqdn) and (not best_name or #name > #best_name) then
          best_name = name
          best_id = tostring(site.SiteId or "")
        end
      end
    end

    local total = tonumber(result.TotalCount or 0) or 0
    local current = tonumber(result.PageNumber or page) or page
    local size = tonumber(result.PageSize or page_size) or page_size
    local count = #as_list(result.Sites)
    if count == 0 or current * size >= total then break end
    page = page + 1
  end

  if not best_name or best_id == "" then
    return nil, "aliesa could not find an ESA site for " .. fqdn
  end
  return best_id, best_name
end

local function list_records(ctx, site_id, fqdn)
  local page = 1
  local page_size = 500
  local records = {}
  while true do
    local result, err = call(ctx, "ListRecords", {
      SiteId = site_id,
      RecordName = fqdn,
      Type = "TXT",
      PageNumber = tostring(page),
      PageSize = tostring(page_size),
    })
    if not result then return nil, err end

    for _, record in ipairs(as_list(result.Records)) do
      if type(record) == "table" then records[#records + 1] = record end
    end

    local total = tonumber(result.TotalCount or 0) or 0
    local current = tonumber(result.PageNumber or page) or page
    local size = tonumber(result.PageSize or page_size) or page_size
    local count = #as_list(result.Records)
    if count == 0 or current * size >= total then break end
    page = page + 1
  end
  return records
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)

  local site_id, siteErr = find_site(ctx, fqdn)
  if not site_id then return nil, siteErr end

  local records, listErr = list_records(ctx, site_id, fqdn)
  if not records then return nil, listErr end
  for _, record in ipairs(records) do
    if lower(record.RecordName) == fqdn and string.upper(trim(record.Type or "")) == "TXT"
      and same_value(value_of(record), challenge.value) then
      return true
    end
  end

  local _, err = call(ctx, "CreateRecord", {
    SiteId = site_id,
    Type = "TXT",
    RecordName = fqdn,
    Ttl = tostring(ttl),
    Data = lactssl.json.encode({ Value = challenge.value }),
  })
  if err then return nil, err end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)

  local site_id, siteErr = find_site(ctx, fqdn)
  if not site_id then return nil, siteErr end

  local records, listErr = list_records(ctx, site_id, fqdn)
  if not records then return nil, listErr end

  for _, record in ipairs(records) do
    if lower(record.RecordName) == fqdn and string.upper(trim(record.Type or "")) == "TXT"
      and same_value(value_of(record), challenge.value) then
      local id = trim(record.RecordId or "")
      if id ~= "" then
        local _, err = call(ctx, "DeleteRecord", { RecordId = id })
        if err then
          local lowered = string.lower(tostring(err))
          if not string.find(lowered, "notexist", 1, true)
            and not string.find(lowered, "not found", 1, true)
            and not string.find(lowered, "invalidrecord", 1, true) then
            return nil, err
          end
        end
      end
    end
  end
  return true
end

return plugin
