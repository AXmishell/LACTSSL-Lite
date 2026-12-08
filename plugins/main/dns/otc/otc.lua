-- lactssl-plugin-files: {"i18n.json":"8d629c05c2005ff23687d36250669bc0cd1014336f1dc9fbe031c21510be6fbc","plugin.json":"bfebfa4adff6b5fa6bd6f0f7981ae2167adc2f0e28eca7cab006e5bb22d77ebd"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "otc",
  name = "Open Telekom Cloud",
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
            key = "otc_private_zone",
            label = "Private Zone",
            type = "text",
          },
          {
            key = "otc_identity_endpoint",
            label = "Identity Endpoint",
            type = "text",
          },
          {
            key = "otc_domain_name",
            label = "Domain Name",
            type = "text",
          },
          {
            key = "otc_user_name",
            label = "User Name",
            type = "text",
          },
          {
            key = "otc_password",
            label = "",
            label_key = "meta.field.password.label",
            secret = true,
            type = "password",
          },
          {
            key = "otc_project_name",
            label = "Project Name",
            type = "text",
          },
        },
        id = "otc",
        name = "Open Telekom Cloud",
      },
    },
  },
}

local DEFAULT_IDENTITY = "https://iam.eu-de.otc.t-systems.com:443/v3/auth/tokens"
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

local function truthy(value)
  local text = lower(trim(value))
  return text == "1" or text == "true" or text == "yes" or text == "on"
end

local function decode(response)
  local body = trim(response and response.body or "")
  if body == "" then return {} end
  local data, err = lactssl.json.decode(body)
  if err or type(data) ~= "table" then return nil, "otc returned invalid JSON" end
  return data
end

local function login(config)
  local user = lactssl.cfg.string(config, "otc_user_name", "")
  local password = lactssl.cfg.string(config, "otc_password", "")
  local domain = lactssl.cfg.string(config, "otc_domain_name", "")
  local project = lactssl.cfg.string(config, "otc_project_name", "")
  if user == "" or password == "" or domain == "" or project == "" then
    return nil, "otc user name, password, domain name and project name are required"
  end

  local endpoint = lactssl.cfg.string(config, "otc_identity_endpoint", "")
  if endpoint == "" then endpoint = DEFAULT_IDENTITY end

  local response, err = lactssl.http.request({
    method = "POST",
    url = endpoint,
    headers = { ["Accept"] = "application/json" },
    json = {
      auth = {
        identity = {
          methods = { "password" },
          password = {
            user = {
              name = user,
              password = password,
              domain = { name = domain },
            },
          },
        },
        scope = { project = { name = project } },
      },
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("otc login failed", response) end

  local token = response.headers and response.headers["x-subject-token"] or ""
  if trim(token) == "" then return nil, "otc login did not return a token" end

  local data, decodeErr = decode(response)
  if not data then return nil, decodeErr end
  local catalog = data.token and data.token.catalog or {}
  local base = nil
  for _, service in ipairs(catalog) do
    if service.type == "dns" and type(service.endpoints) == "table" then
      for _, item in ipairs(service.endpoints) do
        if item.url and trim(item.url) ~= "" then
          base = trim(item.url)
          break
        end
      end
    end
    if base then break end
  end
  if not base then return nil, "otc login did not return a DNS endpoint" end

  base = string.gsub(base, "/+$", "")
  return {
    base = base .. "/v2",
    token = trim(token),
    headers = { ["Accept"] = "application/json", ["X-Auth-Token"] = trim(token) },
  }
end

local function get_zone_id(client, zoneFqdn, privateZone)
  local query = { name = zoneFqdn }
  if privateZone then query.type = "private" end
  local response, err = lactssl.http.request({
    method = "GET",
    url = client.base .. "/zones",
    query = query,
    headers = client.headers,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("otc list zones failed", response) end
  local data, decodeErr = decode(response)
  if not data then return nil, decodeErr end
  for _, zone in ipairs(data.zones or {}) do
    if lower(zone.name) == lower(zoneFqdn) then return tostring(zone.id) end
  end
  return nil, "otc zone " .. zoneFqdn .. " not found"
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = ctx.config or {}
  local client, loginErr = login(config)
  if not client then return nil, loginErr end

  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then return nil, zoneErr end
  local zoneFqdn = strip_dot(zone) .. "."

  local privateZone = truthy(lactssl.cfg.string(config, "otc_private_zone", ""))
  local zoneID, idErr = get_zone_id(client, zoneFqdn, privateZone)
  if not zoneID then return nil, idErr end

  local response, err = lactssl.http.request({
    method = "POST",
    url = client.base .. "/zones/" .. segment(zoneID) .. "/recordsets",
    headers = client.headers,
    json = {
      name = challenge.fqdn,
      description = "Added TXT record for ACME dns-01 challenge",
      type = "TXT",
      ttl = TTL,
      records = { '"' .. challenge.value .. '"' },
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("otc create record set failed", response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = ctx.config or {}
  local client, loginErr = login(config)
  if not client then return nil, loginErr end

  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then return nil, zoneErr end
  local zoneFqdn = strip_dot(zone) .. "."

  local privateZone = truthy(lactssl.cfg.string(config, "otc_private_zone", ""))
  local zoneID, idErr = get_zone_id(client, zoneFqdn, privateZone)
  if not zoneID then return nil, idErr end

  local response, err = lactssl.http.request({
    method = "GET",
    url = client.base .. "/zones/" .. segment(zoneID) .. "/recordsets",
    query = { type = "TXT", name = challenge.fqdn },
    headers = client.headers,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then return fail("otc list record sets failed", response) end

  local data, decodeErr = decode(response)
  if not data then return nil, decodeErr end
  for _, record in ipairs(data.recordsets or {}) do
    if lower(record.type or "") == "txt"
      and (lower(record.name) == lower(challenge.fqdn) or lower(strip_dot(record.name)) == lower(strip_dot(challenge.fqdn)))
      and record.id ~= nil then
      local deleted, deleteErr = lactssl.http.request({
        method = "DELETE",
        url = client.base .. "/zones/" .. segment(zoneID) .. "/recordsets/" .. segment(record.id),
        headers = client.headers,
        timeout_ms = 30000,
      })
      if deleteErr then return nil, deleteErr end
      if deleted.status ~= 404 and not deleted.ok then
        return fail("otc delete record set failed", deleted)
      end
    end
  end
  return true
end

return plugin
