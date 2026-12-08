-- lactssl-plugin-files: {"i18n.json":"5ad5aaa6fa6ce222399b4b1debaa86123dff049aff32dee1f2425d0833769fdb","plugin.json":"513b1bb929b9ba4b4c8a28e310b15bfab03bf4f8336f95596a5503a49a50aa7c"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "syse",
  name = "Syse",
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
            key = "syse_credentials",
            label = "Syse Credentials",
            required = true,
            secret = true,
            type = "textarea",
          },
        },
        id = "syse",
        name = "Syse",
      },
    },
  },
}

local BASE_URL = "https://www.syse.no/api"
local TTL = 120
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
  if err then
    return nil, "syse " .. action .. " returned invalid JSON"
  end
  return data
end

local function split(text, separator)
  local out = {}
  local start = 1
  while true do
    local index = string.find(text, separator, start, true)
    if not index then
      out[#out + 1] = string.sub(text, start)
      break
    end
    out[#out + 1] = string.sub(text, start, index - 1)
    start = index + #separator
  end
  return out
end

-- 解析 SYSE_CREDENTIALS：<zone>:<password>,<zone>:<password>
local function parse_credentials(raw)
  local credentials = {}
  local text = trim(raw)
  if text == "" then return nil, "syse credentials are required" end

  for _, line in ipairs(split(text, ",")) do
    line = trim(line)
    if line ~= "" then
      local index = string.find(line, ":", 1, true)
      if not index then
        return nil, "syse malformed credentials entry: missing ':'"
      end
      local zone = lower(string.sub(line, 1, index - 1))
      local password = trim(string.sub(line, index + 1))
      if zone == "" then
        return nil, "syse malformed credentials entry: empty zone"
      end
      if password == "" then
        return nil, "syse malformed credentials entry: empty password for " .. zone
      end
      credentials[zone] = password
    end
  end

  if next(credentials) == nil then
    return nil, "syse credentials are empty"
  end
  return credentials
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
  local target = lower(zone)
  if name == target then return "" end
  local suffix = "." .. target
  if string.sub(name, -#suffix) == suffix then
    return string.sub(name, 1, #name - #suffix)
  end
  return name
end

local function candidates(fqdn)
  local name = lower(fqdn)
  local out = {}
  local start = 1
  while true do
    local candidate = string.sub(name, start)
    if candidate == "" then break end
    out[#out + 1] = candidate
    local dot = string.find(name, ".", start, true)
    if not dot then break end
    start = dot + 1
  end
  return out
end

local function find_credentials(credentials, fqdn, zone)
  local password = credentials[lower(zone)]
  if password then return lower(zone), password end
  -- SOA 与账号中的 zone 不一致时，回退到 fqdn 的最长匹配后缀。
  for _, candidate in ipairs(candidates(fqdn)) do
    if credentials[candidate] then return candidate, credentials[candidate] end
  end
  return nil, nil
end

local function call(ctx, method, zone, password, suffix, payload)
  local options = {
    method = method,
    url = BASE_URL .. "/dns/" .. lactssl.encoding.url_path_escape(zone) .. (suffix or ""),
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = lactssl.util.basic_auth(zone, password),
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local credentials, credErr = parse_credentials(lactssl.cfg.string((ctx and ctx.config) or {}, "syse_credentials", ""))
  if not credentials then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)

  local authZone, password = find_credentials(credentials, fqdn, zone)
  if not authZone then
    return nil, "syse no credentials found for " .. zone
  end
  local name = subdomain(fqdn, authZone)

  local response, err = call(ctx, "POST", authZone, password, "", {
    type = "TXT",
    prefix = name,
    content = challenge.value,
    ttl = TTL,
    active = true,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "syse create record failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "create record")
  if not data then return nil, decodeErr end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local credentials, credErr = parse_credentials(lactssl.cfg.string((ctx and ctx.config) or {}, "syse_credentials", ""))
  if not credentials then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)

  local authZone, password = find_credentials(credentials, fqdn, zone)
  if not authZone then
    lactssl.log.debug("syse: no credentials found for " .. zone)
    return true
  end
  local name = subdomain(fqdn, authZone)

  local response, err = call(ctx, "GET", authZone, password, "", nil)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "syse list records failed: " .. describe(response)
  end
  local records, decodeErr = decode(response, "list records")
  if not records then return nil, decodeErr end
  if type(records) ~= "table" then return true end

  for _, record in ipairs(records) do
    if type(record) == "table"
      and string.upper(tostring(record.type or "")) == "TXT"
      and tostring(record.prefix or "") == name
      and tostring(record.content or "") == challenge.value
      and record.id ~= nil then
      local deleted, deleteErr = call(ctx, "DELETE", authZone, password,
        "/" .. lactssl.encoding.url_path_escape(tostring(record.id)), nil)
      if deleteErr then return nil, deleteErr end
      if deleted.status ~= 404 and not deleted.ok then
        return nil, "syse delete record failed: " .. describe(deleted)
      end
    end
  end
  return true
end

return plugin
