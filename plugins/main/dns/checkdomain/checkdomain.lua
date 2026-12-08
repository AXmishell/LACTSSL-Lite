-- lactssl-plugin-files: {"i18n.json":"1d643d9656772e6e4f0c4212219db6e85a40203a84b9efaa78e6bc0d8edf6665","plugin.json":"3bbd6ac6b40278d55fc82b81a7fd50b2871cd9d984b8e18a8cb8f82d98edec29"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "checkdomain",
  name = "Checkdomain",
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
            key = "checkdomain_token",
            label = "",
            label_key = "meta.field.token.label",
            secret = true,
            type = "password",
          },
          {
            key = "checkdomain_endpoint",
            label = "Endpoint",
            type = "text",
          },
        },
        id = "checkdomain",
        name = "Checkdomain",
      },
    },
  },
}

local DEFAULT_ENDPOINT = "https://api.checkdomain.de"
local TTL = 300
local MAX_LIMIT = 100

local function strip_dot(value)
  value = lactssl.util.trim(value or "")
  if value == "" then return "" end
  return (string.gsub(value, "%.$", ""))
end

local function ends_with(host, zone)
  host, zone = string.lower(host), string.lower(zone)
  if host == zone then return true end
  if #zone >= #host then return false end
  return string.sub(host, -#zone) == zone and string.sub(host, #host - #zone, #host - #zone) == "."
end

local function trim_suffix(value, suffix)
  if #value >= #suffix and string.sub(value, -#suffix) == suffix then
    return string.sub(value, 1, #value - #suffix)
  end
  return value
end

local function decode(response)
  local body = lactssl.util.trim((response and response.body) or "")
  if body == "" then return nil end
  return lactssl.json.decode(body)
end

local function describe(response)
  local body = lactssl.util.truncate_utf8(((response and response.body) or ""), 400)
  return "HTTP " .. tostring((response and response.status) or 0) .. " " .. tostring(body)
end

local function segment(value)
  return lactssl.encoding.url_path_escape(tostring(value))
end

local function client_of(cfg)
  local token = lactssl.cfg.string(cfg, "checkdomain_token", "")
  if token == "" then return nil, "checkdomain token is required" end
  local endpoint = lactssl.util.trim(lactssl.cfg.string(cfg, "checkdomain_endpoint", ""))
  if endpoint == "" then endpoint = DEFAULT_ENDPOINT end
  endpoint = string.gsub(endpoint, "/+$", "")
  return {
    endpoint = endpoint,
    headers = { ["Authorization"] = "Bearer " .. token, ["Accept"] = "application/json" },
  }
end

local function request(client, method, path, json)
  local options = {
    method = method,
    url = client.endpoint .. path,
    headers = client.headers,
    timeout_ms = 30000,
  }
  if json ~= nil then options.json = json end
  local response, err = lactssl.http.request(options)
  if err then return nil, err end
  return response
end

local function list_domains(client)
  local domains = {}
  local page = 1
  local pages = 1
  while page <= pages and page <= 50 do
    local response, err = request(client, "GET", "/v1/domains?limit=" .. tostring(MAX_LIMIT) .. "&page=" .. tostring(page))
    if not response then return nil, err end
    if not response.ok then return nil, "checkdomain list domains failed: " .. describe(response) end
    local data = decode(response) or {}
    pages = tonumber(data.pages) or 1
    local embedded = data._embedded or {}
    for _, domain in ipairs(embedded.domains or {}) do domains[#domains + 1] = domain end
    page = page + 1
  end
  return domains
end

local function find_domain(client, fqdn)
  local domains, err = list_domains(client)
  if not domains then return nil, err end
  local best = nil
  for _, domain in ipairs(domains) do
    local name = strip_dot(domain.name or "")
    if name ~= "" and ends_with(fqdn, name) and (best == nil or #name > #strip_dot(best.name or "")) then
      best = domain
    end
  end
  if not best then return nil, "checkdomain domain not found for " .. strip_dot(fqdn) end
  return best
end

local function nameservers(client, domain_id)
  local response, err = request(client, "GET", "/v1/domains/" .. segment(domain_id) .. "/nameservers")
  if not response then return nil, err end
  if not response.ok then return nil, "checkdomain nameservers failed: " .. describe(response) end
  return decode(response) or {}
end

local function require_nameservers(info)
  local found1, found2 = false, false
  for _, item in ipairs(info.nameservers or {}) do
    if item.name == "ns.checkdomain.de" then found1 = true end
    if item.name == "ns2.checkdomain.de" then found2 = true end
  end
  if not found1 or not found2 then
    return nil, "checkdomain domain is not using the checkdomain nameservers"
  end
  return true
end

local function list_records(client, domain_id)
  local records = {}
  local page = 1
  local pages = 1
  while page <= pages and page <= 100 do
    local response, err = request(client, "GET",
      "/v1/domains/" .. segment(domain_id) .. "/nameservers/records?limit=" .. tostring(MAX_LIMIT) .. "&page=" .. tostring(page))
    if not response then return nil, err end
    if not response.ok then return nil, "checkdomain list records failed: " .. describe(response) end
    local data = decode(response) or {}
    pages = tonumber(data.pages) or 1
    local embedded = data._embedded or {}
    for _, record in ipairs(embedded.records or {}) do records[#records + 1] = record end
    page = page + 1
  end
  return records
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local client, err = client_of(ctx.config or {})
  if not client then return nil, err end
  local challenge = lactssl.record.get(ctx)
  local domain, domainErr = find_domain(client, challenge.fqdn)
  if not domain then return nil, domainErr end
  local info, nsErr = nameservers(client, domain.id)
  if not info then return nil, nsErr end
  local ok, checkErr = require_nameservers(info)
  if not ok then return nil, checkErr end
  local response, httpErr = request(client, "POST",
    "/v1/domains/" .. segment(domain.id) .. "/nameservers/records", {
      name = challenge.fqdn,
      ttl = TTL,
      type = "TXT",
      value = challenge.value,
    })
  if not response then return nil, httpErr end
  if not response.ok then return nil, "checkdomain create record failed: " .. describe(response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local client, err = client_of(ctx.config or {})
  if not client then return nil, err end
  local challenge = lactssl.record.get(ctx)
  local domain, domainErr = find_domain(client, challenge.fqdn)
  if not domain then return nil, domainErr end
  local info, nsErr = nameservers(client, domain.id)
  if not info then return nil, nsErr end
  local ok, checkErr = require_nameservers(info)
  if not ok then return nil, checkErr end
  local detailResponse, detailErr = request(client, "GET", "/v1/domains/" .. segment(domain.id))
  if not detailResponse then return nil, detailErr end
  if not detailResponse.ok then return nil, "checkdomain domain detail failed: " .. describe(detailResponse) end
  local detail = decode(detailResponse) or {}
  local domainName = strip_dot(detail.name or domain.name or "")
  local records, recordsErr = list_records(client, domain.id)
  if not records then return nil, recordsErr end
  local recordName = challenge.fqdn
  if domainName ~= "" then recordName = trim_suffix(recordName, "." .. domainName .. ".") end
  local includeWWW = false
  local soaTTL = TTL
  if type(info.general) == "table" and info.general.include_www == true then includeWWW = true end
  if type(info.soa) == "table" and tonumber(info.soa.ttl) then soaTTL = tonumber(info.soa.ttl) end
  local kept = {}
  for _, record in ipairs(records) do
    local name = tostring(record.name or "")
    local value = tostring(record.value or "")
    local recordType = string.upper(tostring(record.type or ""))
    local skip = false
    if value == "" then
      skip = true
    elseif recordType == "SOA" or recordType == "NS" or name == "@" or (includeWWW and name == "www") then
      skip = true
    elseif recordType == "TXT" and (recordName == "" or name == recordName) and (challenge.value == "" or value == challenge.value) then
      skip = true
    end
    if not skip then
      local ttl = tonumber(record.ttl) or 0
      if ttl == 0 then ttl = soaTTL end
      kept[#kept + 1] = {
        name = name,
        value = value,
        type = recordType,
        ttl = ttl,
        priority = tonumber(record.priority) or 0,
      }
    end
  end
  local response, httpErr = request(client, "PUT",
    "/v1/domains/" .. segment(domain.id) .. "/nameservers/records", lactssl.json.array(kept))
  if not response then return nil, httpErr end
  if not response.ok then return nil, "checkdomain replace records failed: " .. describe(response) end
  return true
end

return plugin
