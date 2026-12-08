-- lactssl-plugin-files: {"i18n.json":"5fbb3667e10a4c4490fa7176394da940e6ffc87f6d7cfcb5ce9af78afe4631cf","plugin.json":"4ca0020309d617361cca97502f552b1910de4d17f82672bc76df8716a45fc538"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "porkbun",
  name = "Porkbun",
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
            key = "api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            type = "text",
          },
          {
            key = "secret_api_key",
            label = "",
            label_key = "meta.field.secret_api_key.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "porkbun",
        name = "Porkbun",
      },
    },
  },
}

local BASE_URL = "https://api.porkbun.com/api/json/v3"
local TTL = 300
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
  if name == zone_name then return "" end
  local suffix = "." .. zone_name
  if string.sub(name, -#suffix) == suffix then
    return string.sub(name, 1, #name - #suffix)
  end
  return name
end

local function credentials(config)
  local apiKey = lactssl.cfg.string(config, "api_key", "")
  local secret = lactssl.cfg.string(config, "secret_api_key", "")
  if apiKey == "" or secret == "" then
    return nil, "porkbun api key and secret api key are required"
  end
  return { apikey = apiKey, secretapikey = secret }
end

local function call(auth, path, payload)
  local body = { apikey = auth.apikey, secretapikey = auth.secretapikey }
  for key, value in pairs(payload or {}) do body[key] = value end
  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE_URL .. path,
    headers = { ["Accept"] = "application/json" },
    json = body,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, fail("porkbun request failed", response) end
  local data = lactssl.json.decode(response.body or "")
  if type(data) ~= "table" then return nil, "porkbun returned invalid JSON" end
  if lower(data.status or "") ~= "success" then
    return nil, "porkbun API error: " .. tostring(data.message or data.status or "unknown error")
  end
  return data
end

local function unquote(value)
  local text = tostring(value or "")
  text = string.gsub(text, '^"', "")
  text = string.gsub(text, '"$', "")
  return text
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local auth, authErr = credentials(ctx.config or {})
  if not auth then return nil, authErr end

  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then return nil, zoneErr end
  local sub = subdomain(challenge.fqdn, zone)

  local _, createErr = call(auth, "/dns/create/" .. segment(zone), {
    name = sub,
    type = "TXT",
    content = challenge.value,
    ttl = tostring(TTL),
  })
  if createErr then return nil, createErr end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local auth, authErr = credentials(ctx.config or {})
  if not auth then return nil, authErr end

  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then return nil, zoneErr end
  local fqdn = lower(strip_dot(challenge.fqdn))

  local data, listErr = call(auth, "/dns/retrieve/" .. segment(zone))
  if not data then return nil, listErr end

  for _, record in ipairs(data.records or {}) do
    local name = lower(strip_dot(record.name or ""))
    local content = tostring(record.content or "")
    if lower(record.type or "") == "txt"
      and name == fqdn
      and (content == challenge.value or unquote(content) == challenge.value) then
      local _, deleteErr = call(auth, "/dns/delete/" .. segment(zone) .. "/" .. segment(record.id))
      if deleteErr then
        if string.find(deleteErr, "HTTP 404", 1, true)
          or string.find(lower(deleteErr), "not found", 1, true)
          or string.find(lower(deleteErr), "invalid record", 1, true) then
          -- already gone
        else
          return nil, deleteErr
        end
      end
    end
  end
  return true
end

return plugin
