-- lactssl-plugin-files: {"i18n.json":"fd539514bc65922694e8b4c40ba61e6bf1cab465de60980d75add3554447a857","plugin.json":"93618f12a43270c29240b55f17097ef2356d57587e088ed256435d5cb44193de"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "czechia",
  name = "Czechia",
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
            key = "czechia_token",
            label = "",
            label_key = "meta.field.token.label",
            required = true,
            type = "password",
          },
        },
        id = "czechia",
        name = "Czechia",
      },
    },
  },
}

local BASE_URL = "https://api.czechia.com/api"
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

local function fail(prefix, response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  return nil, prefix .. ": HTTP " .. tostring(response and response.status or 0) .. " " .. body
end

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do labels[#labels + 1] = label end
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
  return nil, "could not determine zone for " .. fqdn
end

local function record_body(challenge, zone)
  local fqdn = strip_dot(challenge.fqdn)
  local hostname = fqdn
  if fqdn ~= zone then
    hostname = string.sub(fqdn, 1, #fqdn - #zone - 1)
  end
  return { hostName = hostname, text = challenge.value, ttl = TTL, publishZone = 1 }
end

local function update(ctx, cleanup)
  local token = lactssl.cfg.string(ctx.config or {}, "czechia_token", "")
  if token == "" then return nil, "czechia token is required" end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(fqdn)
  if zoneErr then return nil, zoneErr end

  local response, err = lactssl.http.request({
    method = cleanup and "DELETE" or "POST",
    url = BASE_URL .. "/DNS/" .. lactssl.encoding.url_path_escape(zone) .. "/TXT",
    headers = { ["AuthorizationToken"] = token, ["Accept"] = "application/json" },
    json = record_body(challenge, zone),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if cleanup and response.status == 404 then return true end
  if not response.ok then return fail(cleanup and "czechia delete record failed" or "czechia create record failed", response) end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return update(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return update(ctx, true) end

return plugin
