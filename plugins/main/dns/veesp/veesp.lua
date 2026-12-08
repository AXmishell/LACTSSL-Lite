-- lactssl-plugin-files: {"i18n.json":"69f3127ff5bef1c5bd9130ee4c66364d5c63d95424c5ae439402ab210ca5ea7f","plugin.json":"3839ea262e5bd6aa108410538919e90c02ada6de97a809602f36bbafec897739"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "veesp",
  name = "Veesp",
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
            key = "veesp_username",
            label = "Username",
            required = true,
            type = "text",
          },
          {
            key = "veesp_password",
            label = "Password",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "veesp",
        name = "Veesp",
      },
    },
  },
}

local BASE_URL = "https://secure.veesp.com/api"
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

local function describe(response)
  return "HTTP " .. tostring((response and response.status) or 0) .. " "
    .. lactssl.util.truncate_utf8(trim((response and response.body) or ""), 300)
end

local function auth(cfg)
  local username = lactssl.cfg.string(cfg, "veesp_username", "")
  local password = lactssl.cfg.string(cfg, "veesp_password", "")
  if username == "" or password == "" then
    return nil, "veesp username and password are required"
  end
  return lactssl.util.basic_auth(username, password)
end

local function headers(cfg, hasBody)
  local authorization, err = auth(cfg)
  if not authorization then return nil, err end
  local result = {
    ["Authorization"] = authorization,
    ["Accept"] = "application/json",
  }
  if hasBody then result["Content-Type"] = "application/json" end
  return result
end

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function suffix_ok(zone, name)
  return zone == name or lactssl.util.has_suffix(name, "." .. zone)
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
  for _, url in ipairs(DOH_URLS) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = url,
      query = { name = name, type = "SOA" },
      headers = { ["Accept"] = "application/dns-json" },
      timeout_ms = 8000,
    })
    if not err and response.ok then
      local data = lactssl.json.decode(response.body)
      if type(data) == "table" then
        local owner = soa_name(data)
        if owner and owner ~= "" then return owner end
      end
    end
  end
  return nil
end

local function find_zone(fqdn)
  local name = strip_dot(fqdn)
  local owner = lookup_soa(name)
  if owner and suffix_ok(owner, name) then return owner end
  local labels = labels_of(name)
  for index = 2, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    owner = lookup_soa(candidate)
    if owner and suffix_ok(owner, candidate) then return owner end
  end
  if #labels >= 2 then
    return table.concat(labels, ".", #labels - 1, #labels)
  end
  return nil, "veesp: could not determine DNS zone for " .. name
end

local function relative_name(fqdn, zone)
  local name = strip_dot(fqdn)
  if name == zone then return "" end
  if lactssl.util.has_suffix(name, "." .. zone) then
    return string.sub(name, 1, #name - #zone - 1)
  end
  return name
end

local function list_zones(cfg)
  local hdrs, headerErr = headers(cfg, false)
  if not hdrs then return nil, headerErr end
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE_URL .. "/dns",
    headers = hdrs,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "veesp list zones failed: " .. describe(response) end
  local data = lactssl.json.decode(trim(response.body))
  if type(data) ~= "table" or type(data.zones) ~= "table" then
    return nil, "veesp zones response is invalid"
  end
  return data.zones
end

local function find_zone_entry(zones, zone)
  for _, item in ipairs(zones) do
    if type(item) == "table" and strip_dot(lower(item.name)) == strip_dot(lower(zone)) then
      return item
    end
  end
  return nil
end

local function list_records(cfg, zone)
  local hdrs, headerErr = headers(cfg, false)
  if not hdrs then return nil, headerErr end
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE_URL .. "/service/" .. segment(zone.service_id) .. "/dns/" .. segment(zone.domain_id),
    headers = hdrs,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if response.status == 404 then return {} end
  if not response.ok then return nil, "veesp list records failed: " .. describe(response) end
  local data = lactssl.json.decode(trim(response.body))
  if type(data) ~= "table" then return nil, "veesp records response is invalid" end
  return data.records or {}
end

local function context_of(ctx)
  local cfg = ctx.config or {}
  local hdrs, headerErr = headers(cfg, false)
  if not hdrs then return nil, headerErr end
  local challenge = lactssl.record.get(ctx)
  local zoneName, zoneErr = find_zone(challenge.fqdn)
  if not zoneName then return nil, zoneErr end
  local zones, listErr = list_zones(cfg)
  if not zones then return nil, listErr end
  local zone = find_zone_entry(zones, zoneName)
  if not zone then return nil, "veesp could not find zone " .. zoneName end
  return { cfg = cfg, challenge = challenge, zone = zone, name = relative_name(challenge.fqdn, zoneName) }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, contextErr = context_of(ctx)
  if not state then return nil, contextErr end

  local records, listErr = list_records(state.cfg, state.zone)
  if not records then return nil, listErr end
  for _, record in ipairs(records) do
    if trim(record.type) == "TXT" and record.content == state.challenge.value then
      lactssl.log.debug("veesp: TXT record already present for " .. state.challenge.fqdn)
      return true
    end
  end

  local hdrs, headerErr = headers(state.cfg, true)
  if not hdrs then return nil, headerErr end
  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE_URL .. "/service/" .. segment(state.zone.service_id)
      .. "/dns/" .. segment(state.zone.domain_id) .. "/records",
    headers = hdrs,
    json = {
      name = state.name,
      ttl = TTL,
      type = "TXT",
      content = state.challenge.value,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "veesp add record failed: " .. describe(response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local _, authErr = headers(ctx.config or {}, false)
  if authErr then return nil, authErr end

  local state, contextErr = context_of(ctx)
  if not state then
    lactssl.log.debug("veesp: skip cleanup: " .. tostring(contextErr))
    return true
  end

  local records, listErr = list_records(state.cfg, state.zone)
  if not records then
    lactssl.log.debug("veesp: skip cleanup, cannot list records: " .. tostring(listErr))
    return true
  end

  local deleted = 0
  for _, record in ipairs(records) do
    if trim(record.type) == "TXT" and record.content == state.challenge.value and record.id then
      local hdrs, headerErr = headers(state.cfg, false)
      if not hdrs then return nil, headerErr end
      local response, err = lactssl.http.request({
        method = "DELETE",
        url = BASE_URL .. "/service/" .. segment(state.zone.service_id)
          .. "/dns/" .. segment(state.zone.domain_id) .. "/records/" .. segment(record.id),
        headers = hdrs,
        timeout_ms = 30000,
      })
      if err then return nil, err end
      if not response.ok and response.status ~= 404 then
        return nil, "veesp remove record failed: " .. describe(response)
      end
      deleted = deleted + 1
    end
  end
  if deleted == 0 then
    lactssl.log.debug("veesp: no matching TXT record for " .. state.challenge.fqdn)
  end
  return true
end

return plugin
