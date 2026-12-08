-- lactssl-plugin-files: {"i18n.json":"acf8c63bc82dc324aff3d27884439dd591d59add613a4f95127a527f58b0e175","plugin.json":"d714500a49361d239d9bf9d8df16f8ed4eec36f1d908e2e5832e0981c0f5b85d"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "leaseweb",
  name = "Leaseweb",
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
            key = "leaseweb_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            type = "password",
          },
        },
        id = "leaseweb",
        name = "Leaseweb",
      },
    },
  },
}

local base_url = "https://api.leaseweb.com/hosting/v2"
local TTL = 300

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
  return nil, "leaseweb could not find zone for " .. trim_dot(fqdn)
end

local function api_key(ctx)
  return lactssl.cfg.string(ctx.config or {}, "leaseweb_api_key", "")
end

local function headers(key, json)
  local value = {
    ["X-LSW-Auth"] = key,
    ["Accept"] = "application/json",
  }
  if json then value["Content-Type"] = "application/json" end
  return value
end

local function describe(response)
  return "HTTP " .. tostring((response and response.status) or 0) .. " "
    .. lactssl.util.truncate_utf8(((response and response.body) or ""), 400)
end

local function segment(value)
  return lactssl.encoding.url_path_escape(tostring(value))
end

local function rrset_path(zone, name)
  return "/domains/" .. segment(zone) .. "/resourceRecordSets/" .. segment(name) .. "/TXT"
end

local function contains(list, value)
  if type(list) ~= "table" then return false end
  for _, item in ipairs(list) do
    if item == value then return true end
  end
  return false
end

local function change(ctx, clear)
  local key = api_key(ctx)
  if key == "" then return nil, "leaseweb API key is required" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = trim_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(fqdn)
  if not zone then return nil, zoneErr end
  local name = challenge.fqdn

  local response, err = lactssl.http.request({
    method = "GET",
    url = base_url .. rrset_path(zone, name),
    headers = headers(key, false),
    timeout_ms = 30000,
  })
  if err then return nil, err end

  local existing = nil
  if response.ok and lactssl.util.trim(response.body or "") ~= "" then
    local decoded = lactssl.json.decode(response.body)
    if type(decoded) == "table" then existing = decoded end
  elseif not response.ok and response.status ~= 404 then
    return nil, "leaseweb get RRSet failed: " .. describe(response)
  end

  if clear then
    if not existing then
      lactssl.log.debug("leaseweb: no RRSet found for " .. name)
      return true
    end
    local content = {}
    for _, item in ipairs(existing.content or {}) do
      if item ~= challenge.value then content[#content + 1] = item end
    end
    if #content == #(existing.content or {}) then
      lactssl.log.debug("leaseweb: no TXT record matched " .. name)
      return true
    end
    if #content == 0 then
      local deleted, deleteErr = lactssl.http.request({
        method = "DELETE",
        url = base_url .. rrset_path(zone, name),
        headers = headers(key, false),
        timeout_ms = 30000,
      })
      if deleteErr then return nil, deleteErr end
      if not deleted.ok and deleted.status ~= 404 then
        return nil, "leaseweb delete RRSet failed: " .. describe(deleted)
      end
      return true
    end
    local updated, updateErr = lactssl.http.request({
      method = "PUT",
      url = base_url .. rrset_path(zone, name),
      headers = headers(key, true),
      json = { content = content, ttl = existing.ttl or TTL },
      timeout_ms = 30000,
    })
    if updateErr then return nil, updateErr end
    if not updated.ok then return nil, "leaseweb update RRSet failed: " .. describe(updated) end
    return true
  end

  if not existing then
    local created, createErr = lactssl.http.request({
      method = "POST",
      url = base_url .. "/domains/" .. segment(zone) .. "/resourceRecordSets",
      headers = headers(key, true),
      json = {
        content = { challenge.value },
        name = name,
        ttl = TTL,
        type = "TXT",
      },
      timeout_ms = 30000,
    })
    if createErr then return nil, createErr end
    if not created.ok then return nil, "leaseweb create RRSet failed: " .. describe(created) end
    return true
  end

  if contains(existing.content, challenge.value) then
    return true
  end
  local content = existing.content or {}
  content[#content + 1] = challenge.value
  local updated, updateErr = lactssl.http.request({
    method = "PUT",
    url = base_url .. rrset_path(zone, name),
    headers = headers(key, true),
    json = { content = content, ttl = existing.ttl or TTL },
    timeout_ms = 30000,
  })
  if updateErr then return nil, updateErr end
  if not updated.ok then return nil, "leaseweb update RRSet failed: " .. describe(updated) end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, true) end

return plugin
