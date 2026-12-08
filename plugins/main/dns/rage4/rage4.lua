-- lactssl-plugin-files: {"i18n.json":"ae0c21240f141dc46412b6cf9fc72def26db19ce4e498852a3dec4665eae91cc","plugin.json":"f32fb6bae21f5a34c17b75f7275830f314329ec902ebfc01bc132e23966077d6"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "rage4",
  name = "Rage4",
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
            key = "rage4_username",
            label = "Username",
            required = true,
            type = "text",
          },
          {
            key = "rage4_password",
            label = "Password",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "rage4",
        name = "Rage4",
      },
    },
  },
}

local BASE_URL = "https://rage4.com/rapi"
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

local function decode(response)
  local body = trim(response and response.body or "")
  if body == "" then return nil end
  local data = lactssl.json.decode(body)
  if type(data) ~= "table" then return nil end
  return data
end

local function auth_header(config)
  local username = lactssl.cfg.string(config, "rage4_username", "")
  local password = lactssl.cfg.string(config, "rage4_password", "")
  if username == "" or password == "" then
    return nil, "rage4 username and password are required"
  end
  return lactssl.util.basic_auth(username, password)
end

local function find_domain(auth, zone)
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE_URL .. "/GetDomains",
    headers = { ["Accept"] = "application/json", ["Authorization"] = auth },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("rage4 list domains failed", response) end
  local data = decode(response)
  if type(data) ~= "table" then return nil, "rage4 domains response is invalid" end
  if type(data.domains) == "table" then data = data.domains end
  for _, domain in ipairs(data) do
    if lower(strip_dot(domain.name or "")) == lower(strip_dot(zone)) then
      return domain
    end
  end
  return nil, "rage4 domain " .. strip_dot(zone) .. " not found"
end

local function unquote(value)
  local text = tostring(value or "")
  text = string.gsub(text, '^"', "")
  text = string.gsub(text, '"$', "")
  return text
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local auth, authErr = auth_header(ctx.config or {})
  if not auth then return nil, authErr end

  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then return nil, zoneErr end
  local domain, domainErr = find_domain(auth, zone)
  if not domain then return nil, domainErr end

  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE_URL .. "/CreateRecord",
    headers = { ["Accept"] = "application/json", ["Authorization"] = auth },
    json = {
      id = domain.id,
      name = strip_dot(challenge.fqdn),
      content = challenge.value,
      type = "TXT",
      ttl = TTL,
      isActive = true,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("rage4 create record failed", response) end
  local data = decode(response)
  if data and data.status == false then
    return nil, "rage4 create record failed: " .. tostring(data.error or "unknown error")
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local auth, authErr = auth_header(ctx.config or {})
  if not auth then return nil, authErr end

  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then return nil, zoneErr end
  local domain, domainErr = find_domain(auth, zone)
  if not domain then return nil, domainErr end

  local fqdn = strip_dot(challenge.fqdn)
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE_URL .. "/GetRecords",
    query = { id = tostring(domain.id), name = fqdn },
    headers = { ["Accept"] = "application/json", ["Authorization"] = auth },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then return fail("rage4 list records failed", response) end

  local data = decode(response)
  if type(data) ~= "table" then return true end
  if type(data.records) == "table" then data = data.records end
  for _, record in ipairs(data) do
    local name = lower(strip_dot(record.name or ""))
    local content = tostring(record.content or "")
    if lower(record.type or record.record_type or "") == "txt"
      and name == lower(fqdn)
      and (content == challenge.value or unquote(content) == challenge.value)
      and record.id ~= nil then
      local deleted, deleteErr = lactssl.http.request({
        method = "DELETE",
        url = BASE_URL .. "/DeleteRecord",
        query = { id = tostring(record.id) },
        headers = { ["Accept"] = "application/json", ["Authorization"] = auth },
        timeout_ms = 30000,
      })
      if deleteErr then return nil, deleteErr end
      if deleted.status ~= 404 and not deleted.ok then
        return fail("rage4 delete record failed", deleted)
      end
    end
  end
  return true
end

return plugin
