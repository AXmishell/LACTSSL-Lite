-- lactssl-plugin-files: {"i18n.json":"2c57c480de9c93a6dc3a139ecc9cb34ef925f1d3851787b2a159f300cb80c758","plugin.json":"ac63d6d72ecb9f1011673d7f3d907f03d44a6beeaadce41fec9455e3ca719db7"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "westcn",
  name = "West.cn",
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
            key = "username",
            label = "Username",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "password",
            label = "Password",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "westcn",
        name = "West.cn/西部数码",
      },
    },
  },
}

local BASE_URL = "https://api.west.cn/api/v2/domain/"
local TTL = 60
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

local function subdomain(fqdn, zone)
  local name = lower(fqdn)
  if name == zone then return "@" end
  local suffix = "." .. zone
  if string.sub(name, -#suffix) == suffix then
    return string.sub(name, 1, #name - #suffix)
  end
  return name
end

local function credentials(ctx)
  local cfg = (ctx and ctx.config) or {}
  local username = trim(lactssl.cfg.string(cfg, "username", ""))
  local password = trim(lactssl.cfg.string(cfg, "password", ""))
  if username == "" or password == "" then
    return nil, "westcn: username and password are required"
  end
  return username, password
end

local function call(ctx, act, fields)
  local username, password = credentials(ctx)
  if not username then return nil, password end

  local timestamp = string.format("%.0f", lactssl.time.now_milli())
  local form = {
    act = act,
    username = username,
    time = timestamp,
    token = lactssl.crypto.md5(username .. password .. timestamp),
  }
  for key, value in pairs(fields or {}) do form[key] = value end

  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE_URL,
    query = { act = act },
    form = form,
    headers = { ["Accept"] = "application/json" },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "westcn: " .. act .. " failed: " .. describe(response)
  end

  local decoded, decodeErr = lactssl.json.decode(response.body or "")
  if decodeErr or type(decoded) ~= "table" then
    return nil, "westcn: " .. act .. " returned invalid JSON"
  end
  local result = tonumber(decoded.result or 0) or 0
  if result ~= 200 then
    return nil, "westcn: " .. act .. " failed: " .. tostring(result) .. ": " .. tostring(decoded.msg or "")
  end
  return decoded.data or {}
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)
  local host = subdomain(fqdn, zone)

  local data, err = call(ctx, "adddnsrecord", {
    domain = zone,
    host = host,
    type = "TXT",
    value = challenge.value,
    ttl = TTL,
  })
  if err then return nil, err end
  if type(data) ~= "table" or data.id == nil then
    return nil, "westcn: adddnsrecord returned no record id"
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)
  local host = subdomain(fqdn, zone)

  for page = 1, MAX_PAGES do
    local data, err = call(ctx, "getdnsrecord", {
      domain = zone,
      limit = PAGE_SIZE,
      pageno = page,
    })
    if err then return nil, err end

    local items = type(data) == "table" and data.items or nil
    if type(items) ~= "table" or #items == 0 then break end

    for _, item in ipairs(items) do
      if string.upper(tostring(item.type or "")) == "TXT"
        and (tostring(item.item or "") == host or tostring(item.item or "") == fqdn)
        and tostring(item.value or "") == challenge.value
        and item.id ~= nil then
        local _, delErr = call(ctx, "deldnsrecord", {
          domain = zone,
          id = item.id,
        })
        if delErr then return nil, delErr end
      end
    end

    local total = tonumber(data.total or 0) or 0
    if total > 0 and page * PAGE_SIZE >= total then break end
  end
  return true
end

return plugin
