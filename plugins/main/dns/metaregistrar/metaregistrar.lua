-- lactssl-plugin-files: {"i18n.json":"e6945c78b307dcac914a4be38db04a50d0115f0b3870b8aa2c24fd2cca0b7895","plugin.json":"4b0aa59ac6d92180760771143267fa5cca438bf5eb48d8c06d833553b21490ae"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "metaregistrar",
  name = "Metaregistrar",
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
            key = "metaregistrar_api_token",
            label = "",
            label_key = "meta.field.api_token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "metaregistrar",
        name = "Metaregistrar",
      },
    },
  },
}

local BASE = "https://api.metaregistrar.com"
local TTL = 120

local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://dns.google/resolve",
  "https://cloudflare-dns.com/dns-query",
}

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return string.gsub(trim(value), "%.$", "")
end

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function fail(prefix, response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  return nil, prefix .. ": HTTP " .. tostring(response and response.status or 0) .. " " .. body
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
      query = { name = name, type = "SOA" },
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

local function find_zone(fqdn)
  local owner = lookup_soa(fqdn)
  if owner and (owner == fqdn or lactssl.util.has_suffix(fqdn, "." .. owner)) then return owner end

  local labels = labels_of(fqdn)
  for index = 2, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    owner = lookup_soa(candidate)
    if owner and (owner == candidate or lactssl.util.has_suffix(candidate, "." .. owner)) then
      return owner
    end
  end
  return nil, "could not determine zone for " .. fqdn
end

local function patch(token, zone, payload)
  local response, err = lactssl.http.request({
    method = "PATCH",
    url = BASE .. "/dnszone/" .. lactssl.encoding.url_path_escape(zone),
    headers = {
      ["token"] = token,
      ["Accept"] = "application/json",
    },
    json = payload,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  return response
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local token = lactssl.cfg.string(ctx.config or {}, "metaregistrar_api_token", "")
  if token == "" then return nil, "metaregistrar api_token is required" end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(fqdn)
  if not zone then return nil, zoneErr end

  local response, err = patch(token, zone, {
    add = {
      { name = fqdn, type = "TXT", ttl = TTL, content = challenge.value },
    },
  })
  if not response then return nil, err end
  if not response.ok then return fail("metaregistrar add record failed", response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local token = lactssl.cfg.string(ctx.config or {}, "metaregistrar_api_token", "")
  if token == "" then return nil, "metaregistrar api_token is required" end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(fqdn)
  if not zone then return nil, zoneErr end

  local response, err = patch(token, zone, {
    rem = {
      { name = fqdn, type = "TXT", ttl = TTL, content = '"' .. challenge.value .. '"' },
    },
  })
  if not response then return nil, err end
  if response.ok then return true end
  if response.status == 404 then return true end

  local body = string.lower(trim(response.body or ""))
  if string.find(body, "not found", 1, true) or string.find(body, "does not exist", 1, true)
    or string.find(body, "does_not_exist", 1, true) or string.find(body, "notexist", 1, true) then
    lactssl.log.debug("metaregistrar: record already absent for " .. fqdn)
    return true
  end
  return fail("metaregistrar remove record failed", response)
end

return plugin
