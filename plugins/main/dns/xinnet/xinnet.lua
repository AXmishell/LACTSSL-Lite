-- lactssl-plugin-files: {"i18n.json":"913f5d49a54fa3adb57e612768caad54025defe992d6918c776adf52e137de5f","plugin.json":"fc4b2f9df5aaa1243bf89071fb2db7c55790bea798be9c77ba6dc68c8237af29"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "xinnet",
  name = "Xinnet",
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
            key = "xinnet_secret",
            label = "Application secret",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "xinnet_agent_id",
            label = "Agent ID",
            required = true,
            type = "text",
          },
        },
        id = "xinnet",
        name = "Xinnet",
      },
    },
  },
}

local BASE_URL = "https://apiv2.xinnet.com"
local TTL = 120
local PAGE_SIZE = 100
local MAX_PAGES = 20
local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://cloudflare-dns.com/dns-query",
}
local SECOND_LEVEL = {
  ["co.uk"] = true, ["org.uk"] = true, ["me.uk"] = true, ["ac.uk"] = true,
  ["com.au"] = true, ["net.au"] = true, ["org.au"] = true,
  ["co.jp"] = true, ["co.nz"] = true, ["co.za"] = true,
  ["com.cn"] = true, ["net.cn"] = true, ["org.cn"] = true, ["gov.cn"] = true,
  ["com.hk"] = true, ["com.tw"] = true, ["co.kr"] = true, ["com.sg"] = true,
  ["com.br"] = true, ["com.mx"] = true, ["com.tr"] = true, ["co.in"] = true,
  ["co.il"] = true, ["com.ar"] = true, ["com.pl"] = true, ["co.id"] = true,
  ["com.my"] = true, ["com.vn"] = true, ["co.th"] = true, ["com.ph"] = true,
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

local function credentials(ctx)
  local cfg = (ctx and ctx.config) or {}
  local secret = trim(lactssl.cfg.string(cfg, "xinnet_secret", ""))
  local agent_id = trim(lactssl.cfg.string(cfg, "xinnet_agent_id", ""))
  if secret == "" or agent_id == "" then
    return nil, "xinnet: xinnet_secret and xinnet_agent_id are required"
  end
  return secret, agent_id
end

local function is_missing(message)
  local text = lower(message)
  return string.find(text, "not exist", 1, true) ~= nil
    or string.find(text, "不存在", 1, true) ~= nil
    or string.find(text, "not found", 1, true) ~= nil
end

-- https://apidoc.xin.cn/doc-7283837：HMAC-SHA256 签名。
local function call(ctx, path, payload)
  local secret, agent_id = credentials(ctx)
  if not secret then return nil, agent_id end

  local body = lactssl.json.encode(payload or {})
  local timestamp = lactssl.time.format_utc(lactssl.time.now(), "20060102T150405Z")
  local string_to_sign = "HMAC-SHA256\n" .. timestamp .. "\nPOST\n" .. path .. "/\n" .. body
  local signature = lactssl.crypto.hmac_sha256(secret, string_to_sign)

  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE_URL .. path,
    body = body,
    content_type = "application/json",
    headers = {
      ["Accept"] = "application/json",
      ["Timestamp"] = timestamp,
      ["Authorization"] = "HMAC-SHA256 Access=" .. agent_id .. ", Signature=" .. signature,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end

  if not response.ok then
    return nil, "xinnet: " .. path .. " failed: " .. describe(response)
  end

  local decoded, decodeErr = lactssl.json.decode(response.body or "")
  if decodeErr or type(decoded) ~= "table" then
    return nil, "xinnet: " .. path .. " returned invalid JSON"
  end
  local code = tostring(decoded.code or "")
  if code ~= "0" then
    return nil, "xinnet: " .. path .. " failed: " .. code .. ": " .. tostring(decoded.msg or "")
  end
  return decoded.data, nil
end

local function find_records(ctx, zone, fqdn, value)
  local domain, domainErr = call(ctx, "/api/dns/queryDomain", { domainName = zone })
  if not domain then
    if is_missing(domainErr) then return {} end
    return nil, domainErr
  end

  local domain_id = type(domain) == "table" and domain.id or nil
  if domain_id == nil then
    return nil, "xinnet: queryDomain returned no domain id for " .. zone
  end

  local matches = {}
  for page = 1, MAX_PAGES do
    local data, err = call(ctx, "/api/dns/queryRecordsPage", {
      domainName = zone,
      domainId = domain_id,
      pageNo = page,
      pageSize = PAGE_SIZE,
    })
    if err then return nil, err end
    if type(data) ~= "table" then break end

    local list = data.list
    if type(list) ~= "table" or #list == 0 then break end
    for _, record in ipairs(list) do
      if string.upper(tostring(record.type or "")) == "TXT"
        and (tostring(record.recordName or "") == fqdn or tostring(record.recordName or "") == zone)
        and tostring(record.value or "") == value
        and record.recordId ~= nil then
        matches[#matches + 1] = record
      end
    end

    local total = tonumber(data.totalPageCount or 0) or 0
    if total <= page then break end
  end
  return matches
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)

  local _, err = call(ctx, "/api/dns/create", {
    domainName = zone,
    recordName = fqdn,
    type = "TXT",
    value = challenge.value,
    line = "默认",
    ttl = TTL,
  })
  if err then return nil, err end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)

  local records, err = find_records(ctx, zone, fqdn, challenge.value)
  if not records then return nil, err end

  for _, record in ipairs(records) do
    local _, delErr = call(ctx, "/api/dns/delete", {
      domainName = zone,
      recordId = record.recordId,
    })
    if delErr and not is_missing(delErr) then return nil, delErr end
  end
  return true
end

return plugin
