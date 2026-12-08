-- lactssl-plugin-files: {"i18n.json":"2ea618d1450d7f03cbdc859c9da0b2fa2fbe7b87a439e0dce39205a332d3027e","plugin.json":"5beb1f08c76c6b0156cc19142a1f0cff3f1076d9135e08bf9b9f4432bd89a6ba"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "yandex360",
  name = "Yandex 360",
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
            key = "yandex360_oauth_token",
            label = "OAuth Token",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "yandex360_org_id",
            label = "Org ID",
            required = true,
            type = "text",
          },
        },
        id = "yandex360",
        name = "Yandex 360",
      },
    },
  },
}

local BASE_URL = "https://api360.yandex.net"
local TTL = 21600
local PAGE_SIZE = 100
local MAX_PAGES = 50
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
  local token = trim(lactssl.cfg.string(cfg, "yandex360_oauth_token", ""))
  local org_id = trim(lactssl.cfg.string(cfg, "yandex360_org_id", ""))
  if token == "" or org_id == "" then
    return nil, "yandex360: yandex360_oauth_token and yandex360_org_id are required"
  end
  return token, org_id
end

local function call(ctx, method, zone, suffix, payload, query)
  local token, org_id = credentials(ctx)
  if not token then return nil, org_id end

  local url = BASE_URL .. "/directory/v1/org/" .. lactssl.encoding.url_path_escape(org_id)
    .. "/domains/" .. lactssl.encoding.url_path_escape(zone) .. "/dns" .. (suffix or "")
  local options = {
    method = method,
    url = url,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "OAuth " .. token,
    },
    query = query,
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end

  local response, err = lactssl.http.request(options)
  if err then return nil, err end
  return response
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)
  local name = subdomain(fqdn, zone)

  local response, err = call(ctx, "POST", zone, "", {
    name = name,
    ttl = TTL,
    text = challenge.value,
    type = "TXT",
  })
  if err then return nil, err end
  if response.status == 404 then
    return nil, "yandex360: domain not found in organization: " .. zone
  end
  if not response.ok then
    return nil, "yandex360: add DNS record failed: " .. describe(response)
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
  local name = subdomain(fqdn, zone)

  for page = 1, MAX_PAGES do
    local response, err = call(ctx, "GET", zone, "", nil, {
      page = page,
      perPage = PAGE_SIZE,
    })
    if err then return nil, err end
    if response.status == 404 then return true end
    if not response.ok then
      return nil, "yandex360: list DNS records failed: " .. describe(response)
    end

    local decoded, decodeErr = lactssl.json.decode(response.body or "")
    if decodeErr or type(decoded) ~= "table" then
      return nil, "yandex360: list DNS records returned invalid JSON"
    end
    local records = decoded.records
    if type(records) ~= "table" or #records == 0 then break end

    for _, record in ipairs(records) do
      if string.upper(tostring(record.type or "")) == "TXT"
        and tostring(record.text or "") == challenge.value
        and (tostring(record.name or "") == name or tostring(record.name or "") == fqdn)
        and record.recordId ~= nil then
        local del, delErr = call(ctx, "DELETE", zone, "/" .. tostring(record.recordId))
        if delErr then return nil, delErr end
        if del.status ~= 404 and not del.ok then
          return nil, "yandex360: delete DNS record failed: " .. describe(del)
        end
      end
    end

    local pages = tonumber(decoded.pages or 0) or 0
    if pages <= page then break end
  end
  return true
end

return plugin
