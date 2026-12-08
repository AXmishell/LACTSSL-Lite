-- lactssl-plugin-files: {"i18n.json":"d915251d4daaaf2dd52217bc05aa63797c2120bc8f26b40b670e5c3e8df624d5","plugin.json":"ee3abc79ea5e987d0a0183f0e615b23a7afc7d8bebd20f27b253e96a4ad22876"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "lightsail",
  name = "Amazon Lightsail",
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
            key = "session_token",
            label = "Session Token",
            secret = true,
            type = "password",
          },
          {
            key = "dns_zone",
            label = "DNS Zone",
            type = "text",
          },
          {
            key = "lightsail_region",
            label = "Lightsail Region",
            type = "text",
          },
        },
        id = "lightsail",
        name = "Amazon Lightsail",
      },
    },
  },
}

local service = "lightsail"
local target_prefix = "Lightsail_20161128."
local content_type = "application/x-amz-json-1.1"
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

local function check_credentials(ctx)
  local config = ctx.config or {}
  if lactssl.cfg.string(config, "access_key_id", "") == "" then
    return nil, "lightsail access key ID is required"
  end
  if lactssl.cfg.string(config, "secret_access_key", "") == "" then
    return nil, "lightsail secret access key is required"
  end
  return true
end

local function region(ctx)
  local value = lactssl.cfg.string(ctx.config or {}, "lightsail_region", "us-east-1")
  if value == "" then value = "us-east-1" end
  return value
end

local function sign_headers(ctx, body, target)
  local config = ctx.config or {}
  local access_key = lactssl.cfg.string(config, "access_key_id", "")
  local secret = lactssl.cfg.string(config, "secret_access_key", "")
  local session_token = lactssl.cfg.string(config, "session_token", "")
  local region_id = region(ctx)
  local host = service .. "." .. region_id .. ".amazonaws.com"

  local now = lactssl.time.now()
  local timestamp = lactssl.time.format_utc(now, "20060102T150405Z")
  local short_date = lactssl.time.format_utc(now, "20060102")

  local headers = {
    ["content-type"] = content_type,
    ["host"] = host,
    ["x-amz-date"] = timestamp,
    ["x-amz-target"] = target_prefix .. target,
  }
  if session_token ~= "" then
    headers["x-amz-security-token"] = session_token
  end

  local names = { "content-type", "host", "x-amz-date" }
  if session_token ~= "" then names[#names + 1] = "x-amz-security-token" end
  names[#names + 1] = "x-amz-target"
  table.sort(names)

  local lines = {}
  for _, name in ipairs(names) do
    lines[#lines + 1] = name .. ":" .. headers[name]
  end
  local canonical_headers = table.concat(lines, "\n")
  local signed_headers = table.concat(names, ";")

  local canonical_request = "POST\n/\n\n" .. canonical_headers .. "\n\n"
    .. signed_headers .. "\n" .. lactssl.crypto.sha256(body)
  local scope = short_date .. "/" .. region_id .. "/" .. service .. "/aws4_request"
  local string_to_sign = "AWS4-HMAC-SHA256\n" .. timestamp .. "\n" .. scope
    .. "\n" .. lactssl.crypto.sha256(canonical_request)

  local k_date = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256("AWS4" .. secret, short_date))
  local k_region = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(k_date, region_id))
  local k_service = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(k_region, service))
  local k_signing = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(k_service, "aws4_request"))
  local signature = lactssl.crypto.hmac_sha256(k_signing, string_to_sign)

  local request_headers = {
    ["Content-Type"] = content_type,
    ["X-Amz-Date"] = timestamp,
    ["X-Amz-Target"] = target_prefix .. target,
    ["Authorization"] = "AWS4-HMAC-SHA256 Credential=" .. access_key .. "/" .. scope
      .. ", SignedHeaders=" .. signed_headers .. ", Signature=" .. signature,
  }
  if session_token ~= "" then
    request_headers["X-Amz-Security-Token"] = session_token
  end

  return request_headers, "https://" .. host .. "/"
end

local function call(ctx, target, payload)
  local body = lactssl.json.encode(payload)
  local headers, url = sign_headers(ctx, body, target)
  return lactssl.http.request({
    method = "POST",
    url = url,
    headers = headers,
    body = body,
    content_type = content_type,
    timeout_ms = 30000,
  })
end

local function zone_of(ctx, fqdn)
  local zone = lactssl.cfg.string(ctx.config or {}, "dns_zone", "")
  if zone == "" then zone = find_zone(fqdn) end
  return lower(unfqdn(zone))
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local zone = zone_of(ctx, fqdn)
  if zone == "" then return nil, "lightsail DNS zone is required" end

  local response, err = call(ctx, "CreateDomainEntry", {
    domainName = zone,
    domainEntry = {
      name = fqdn,
      target = '"' .. challenge.value .. '"',
      type = "TXT",
    },
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "lightsail create domain entry failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local zone = zone_of(ctx, fqdn)
  if zone == "" then return nil, "lightsail DNS zone is required" end

  local response, err = call(ctx, "DeleteDomainEntry", {
    domainName = zone,
    domainEntry = {
      name = fqdn,
      target = '"' .. challenge.value .. '"',
      type = "TXT",
    },
  })
  if err then return nil, err end
  if not response.ok then
    local text = lower(response.body or "")
    if response.status == 404 or string.find(text, "notfound", 1, true)
      or string.find(text, "does not exist", 1, true) then
      return true
    end
    return nil, "lightsail delete domain entry failed: " .. describe(response)
  end
  return true
end

return plugin
