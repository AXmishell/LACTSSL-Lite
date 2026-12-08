-- lactssl-plugin-files: {"i18n.json":"cf15b7d301d4501c09c1fdf852e62e6184da486d56aa14c378e3c019c2e5cf57","plugin.json":"a68a927817a162e915ca01a4d9ecb51d832e9702df985deba2d6adae8f9ce347"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "keyhelp",
  name = "KeyHelp",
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
            key = "keyhelp_base_url",
            label = "",
            label_key = "meta.field.base_url.label",
            required = true,
            type = "text",
          },
          {
            key = "keyhelp_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            type = "password",
          },
        },
        id = "keyhelp",
        name = "KeyHelp",
      },
    },
  },
}

local TTL = 120

local function trim_dot(value)
  return (string.gsub(lactssl.util.trim(value or ""), "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function candidates(fqdn)
  local labels = {}
  for label in string.gmatch(trim_dot(fqdn), "[^.]+") do labels[#labels + 1] = label end
  local names = {}
  for i = 1, #labels do
    names[#names + 1] = table.concat(labels, ".", i, #labels)
  end
  return names
end

-- Resolve the authoritative zone through a public DNS-over-HTTPS SOA lookup.
local function lookup_soa(name)
  local response, err = lactssl.http.request({
    method = "GET",
    url = "https://cloudflare-dns.com/dns-query",
    query = { name = name, type = "SOA" },
    headers = { ["Accept"] = "application/dns-json" },
    timeout_ms = 15000,
  })
  if err or not response.ok then return nil end
  local data, decodeErr = lactssl.json.decode(response.body or "")
  if decodeErr or type(data) ~= "table" then return nil end
  local answers = data.Answer
  if type(answers) ~= "table" then answers = data.Authority end
  if type(answers) ~= "table" then return nil end
  for _, answer in ipairs(answers) do
    if tonumber(answer.type) == 6 and answer.name then
      return lower(trim_dot(answer.name))
    end
  end
  return nil
end

local function find_zone(fqdn)
  for _, name in ipairs(candidates(fqdn)) do
    local zone = lookup_soa(name)
    if zone then return zone end
  end
  return nil, "keyhelp could not find zone for " .. trim_dot(fqdn)
end

local function config(ctx)
  local cfg = ctx.config or {}
  local base = lactssl.util.trim(lactssl.cfg.string(cfg, "keyhelp_base_url", ""))
  local apiKey = lactssl.cfg.string(cfg, "keyhelp_api_key", "")
  if base == "" then return nil, "keyhelp base URL is required" end
  if apiKey == "" then return nil, "keyhelp API key is required" end
  base = string.gsub(base, "/+$", "")
  return { base = base .. "/api/v2", apiKey = apiKey }
end

local function describe(response)
  return "HTTP " .. tostring((response and response.status) or 0) .. " "
    .. lactssl.util.truncate_utf8(((response and response.body) or ""), 400)
end

local function request_json(ctx, conf, method, path, query, payload)
  local response, err = lactssl.http.request({
    method = method,
    url = conf.base .. path,
    query = query,
    headers = {
      ["X-Api-Key"] = conf.apiKey,
      ["Accept"] = "application/json",
      ["Content-Type"] = "application/json",
    },
    json = payload,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local data = nil
  if lactssl.util.trim(response.body or "") ~= "" then
    local decoded = lactssl.json.decode(response.body)
    if type(decoded) == "table" then data = decoded end
  end
  if not response.ok then
    return nil, "keyhelp API " .. describe(response)
  end
  return data
end

local function find_domain(ctx, conf, zone)
  local domains, err = request_json(ctx, conf, "GET", "/domains", { sort = "domain_utf8" })
  if not domains then return nil, err end
  if type(domains) ~= "table" then return nil, "keyhelp returned no domains" end
  for _, domain in ipairs(domains) do
    if type(domain) == "table"
      and (lower(domain.domain_utf8 or "") == lower(zone)
        or lower(domain.domain or "") == lower(zone)) then
      return domain
    end
  end
  return nil, "keyhelp domain not found: " .. zone
end

local function list_records(ctx, conf, domainID)
  local data, err = request_json(ctx, conf, "GET", "/dns/" .. tostring(domainID))
  if not data then return nil, err end
  local records = data.records
  if type(records) ~= "table" then records = {} end
  if type(records.other) ~= "table" then records.other = {} end
  return data, records
end

local function change(ctx, clear)
  local conf, cfgErr = config(ctx)
  if not conf then return nil, cfgErr end
  local challenge = lactssl.record.get(ctx)
  local fqdn = trim_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(fqdn)
  if not zone then return nil, zoneErr end
  local domain, domainErr = find_domain(ctx, conf, zone)
  if not domain then return nil, domainErr end

  local domainRecords, records = list_records(ctx, conf, domain.id)
  if not domainRecords then return nil, records end

  if clear then
    local remaining = {}
    local removed = 0
    for _, record in ipairs(records.other) do
      if type(record) == "table" and record.type == "TXT" and record.value == challenge.value then
        removed = removed + 1
      else
        remaining[#remaining + 1] = record
      end
    end
    if removed == 0 then
      lactssl.log.debug("keyhelp: no TXT record matched " .. fqdn)
      return true
    end
    local _, updateErr = request_json(ctx, conf, "PUT", "/dns/" .. tostring(domain.id), nil, {
      dkim_record = domainRecords.dkim_record,
      records = {
        soa = records.soa,
        other = remaining,
      },
    })
    if updateErr then return nil, updateErr end
    return true
  end

  local subDomain = string.sub(fqdn, 1, #fqdn - #zone - 1)
  records.other[#records.other + 1] = {
    host = subDomain,
    ttl = TTL,
    type = "TXT",
    value = challenge.value,
  }
  local _, updateErr = request_json(ctx, conf, "PUT", "/dns/" .. tostring(domain.id), nil, {
    dkim_record = domainRecords.dkim_record,
    records = {
      soa = records.soa,
      other = records.other,
    },
  })
  if updateErr then return nil, updateErr end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, true) end

return plugin
