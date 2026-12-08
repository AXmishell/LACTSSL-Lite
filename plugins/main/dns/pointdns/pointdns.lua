-- lactssl-plugin-files: {"i18n.json":"37ae6425ef28a23225f0bfe7cc66b8729d380c6e9393a51731ad1fab5c0693e3","plugin.json":"cb57a16cf46420143da0b71d1cfaa05cd6199dc0ac028d3b6681fadc5c1474a4"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "pointdns",
  name = "PointDNS/PointHQ",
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
            key = "pointdns_username",
            label = "Username",
            required = true,
            type = "text",
          },
          {
            key = "pointdns_password",
            label = "Password",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "pointdns",
        name = "PointDNS/PointHQ",
      },
    },
  },
}

local BASE_URL = "https://api.pointhq.com"
local TTL = 120
local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://dns.google/resolve",
  "https://cloudflare-dns.com/dns-query",
}

local function trim(value) return lactssl.util.trim(tostring(value or "")) end
local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end
local function lower(value) return string.lower(tostring(value or "")) end
local function segment(value) return lactssl.encoding.url_path_escape(tostring(value)) end

local function fail(prefix, response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  return nil, prefix .. ": HTTP " .. tostring(response and response.status or 0) .. " " .. body
end

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(strip_dot(domain), "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function soa_name(data)
  for _, key in ipairs({ "Answer", "Authority" }) do
    local records = data[key]
    if type(records) == "table" then
      for _, record in ipairs(records) do
        if tonumber(record.type) == 6 and type(record.name) == "string" then
          return strip_dot(record.name)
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
      query = { name = strip_dot(name) .. ".", type = "SOA" },
      headers = { ["Accept"] = "application/dns-json" },
      timeout_ms = 8000,
    })
    if not err and response.ok then
      local data = lactssl.json.decode(response.body)
      if type(data) == "table" then
        local owner = soa_name(data)
        if owner then return owner end
      end
    end
  end
  return nil
end

local function zone_is_suffix(zone, fqdn)
  return zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone)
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
  return nil, "could not determine zone for " .. strip_dot(fqdn)
end

local function subdomain(fqdn, zone)
  local name = strip_dot(fqdn)
  local zone_name = strip_dot(zone)
  local suffix = "." .. zone_name
  if name == zone_name then return "" end
  if string.sub(name, -#suffix) == suffix then
    return string.sub(name, 1, #name - #suffix)
  end
  return name
end

local function auth_header(config)
  local username = lactssl.cfg.string(config, "pointdns_username", "")
  local password = lactssl.cfg.string(config, "pointdns_password", "")
  if username == "" or password == "" then
    return nil, "pointdns username and password are required"
  end
  return lactssl.util.basic_auth(username, password)
end

local function unquote(value)
  local text = tostring(value or "")
  text = string.gsub(text, '^"', "")
  text = string.gsub(text, '"$', "")
  return text
end

local function records(response)
  if response.body == nil or trim(response.body) == "" then return {} end
  local data = lactssl.json.decode(response.body)
  if type(data) ~= "table" then return {} end
  if type(data.zone_records) == "table" then return data.zone_records end
  if type(data.records) == "table" then return data.records end
  return data
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local auth, authErr = auth_header(ctx.config or {})
  if not auth then return nil, authErr end

  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then return nil, zoneErr end
  local sub = subdomain(challenge.fqdn, zone)

  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE_URL .. "/zones/" .. segment(zone) .. "/records",
    headers = { ["Accept"] = "application/json", ["Authorization"] = auth },
    json = { name = sub, data = challenge.value, ttl = TTL, record_type = "TXT" },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("pointdns create record failed", response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local auth, authErr = auth_header(ctx.config or {})
  if not auth then return nil, authErr end

  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then return nil, zoneErr end
  local fqdn = strip_dot(challenge.fqdn)

  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE_URL .. "/zones/" .. segment(zone) .. "/records",
    query = { record_type = "TXT" },
    headers = { ["Accept"] = "application/json", ["Authorization"] = auth },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then return fail("pointdns list records failed", response) end

  for _, item in ipairs(records(response)) do
    local record = item.zone_record or item
    local recordName = strip_dot(record.name or "")
    local recordData = tostring(record.data or "")
    if lower(record.record_type or "") == "txt"
      and recordName == fqdn
      and (recordData == challenge.value or unquote(recordData) == challenge.value) then
      local deleted, deleteErr = lactssl.http.request({
        method = "DELETE",
        url = BASE_URL .. "/zones/" .. segment(zone) .. "/records/" .. segment(record.id),
        headers = { ["Accept"] = "application/json", ["Authorization"] = auth },
        timeout_ms = 30000,
      })
      if deleteErr then return nil, deleteErr end
      if deleted.status ~= 404 and not deleted.ok then
        return fail("pointdns delete record failed", deleted)
      end
    end
  end
  return true
end

return plugin
