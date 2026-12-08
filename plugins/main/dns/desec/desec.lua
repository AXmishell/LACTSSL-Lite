-- lactssl-plugin-files: {"i18n.json":"76e7db90b929a9ae5b2b7460b7b68677aa51e202b96b7d46192db45bd7826c2d","plugin.json":"8cc264233eb68d37e0a1e98c37b1f3a1c37033b907f334dec782ed543f943efd"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "desec",
  name = "DeSEC DNS",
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
            key = "desec_token",
            label = "",
            label_key = "meta.field.token.label",
            required = true,
            type = "password",
          },
        },
        id = "desec",
        name = "DeSEC DNS",
      },
    },
  },
}

local BASE_URL = "https://desec.io/api/v1"
local TTL = 3600

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return string.gsub(trim(value), "%.$", "")
end

local function headers(token)
  return {
    ["Authorization"] = "Token " .. token,
    ["Accept"] = "application/json",
    ["Content-Type"] = "application/json",
  }
end

local function fail(prefix, response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  return nil, prefix .. ": HTTP " .. tostring(response and response.status or 0) .. " " .. body
end

local function find_zone(token, fqdn)
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE_URL .. "/domains/",
    headers = headers(token),
    query = { owns_qname = fqdn },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("desec list domains failed", response) end

  local domains, decodeErr = lactssl.json.decode(response.body)
  if decodeErr then return nil, "desec domains response is invalid: " .. tostring(decodeErr) end
  if type(domains) ~= "table" or #domains == 0 then
    return nil, "desec could not find a responsible domain for " .. fqdn
  end
  local name = strip_dot(domains[1].name or "")
  if name == "" then return nil, "desec responsible domain response is invalid" end
  return name
end

local function relative_name(fqdn, zone)
  if fqdn == zone then return "" end
  return string.sub(fqdn, 1, #fqdn - #zone - 1)
end

local function rrset_path(zone, name)
  local sub = name ~= "" and name or "@"
  return BASE_URL .. "/domains/" .. lactssl.encoding.url_path_escape(zone)
    .. "/rrsets/" .. lactssl.encoding.url_path_escape(sub) .. "/TXT/"
end

local function get_rrset(token, zone, name)
  local response, err = lactssl.http.request({
    method = "GET",
    url = rrset_path(zone, name),
    headers = headers(token),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if response.status == 404 then return nil end
  if not response.ok then return nil, fail("desec get rrset failed", response) end

  local rrset, decodeErr = lactssl.json.decode(response.body)
  if decodeErr then return nil, "desec rrset response is invalid: " .. tostring(decodeErr) end
  if type(rrset) ~= "table" then return nil, "desec rrset response is invalid" end
  return rrset
end

local function present(ctx, token)
  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(token, fqdn)
  if not zone then return nil, zoneErr end

  local name = relative_name(fqdn, zone)
  local quoted = '"' .. challenge.value .. '"'
  local rrset, getErr = get_rrset(token, zone, name)
  if getErr then return nil, getErr end

  local response, err
  if rrset then
    local records = {}
    if type(rrset.records) == "table" then
      for _, record in ipairs(rrset.records) do records[#records + 1] = record end
    end
    records[#records + 1] = quoted
    response, err = lactssl.http.request({
      method = "PATCH",
      url = rrset_path(zone, name),
      headers = headers(token),
      json = { records = records },
      timeout_ms = 30000,
    })
  else
    response, err = lactssl.http.request({
      method = "POST",
      url = BASE_URL .. "/domains/" .. lactssl.encoding.url_path_escape(zone) .. "/rrsets/",
      headers = headers(token),
      json = { domain = zone, subname = name, type = "TXT", records = { quoted }, ttl = TTL },
      timeout_ms = 30000,
    })
  end
  if err then return nil, err end
  if not response.ok then return fail("desec update rrset failed", response) end
  return true
end

local function cleanup(ctx, token)
  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(token, fqdn)
  if not zone then return nil, zoneErr end

  local name = relative_name(fqdn, zone)
  local rrset, getErr = get_rrset(token, zone, name)
  if getErr then return nil, getErr end
  if not rrset then return true end

  local quoted = '"' .. challenge.value .. '"'
  local records = {}
  if type(rrset.records) == "table" then
    for _, record in ipairs(rrset.records) do
      if record ~= quoted then records[#records + 1] = record end
    end
  end

  local response, err = lactssl.http.request({
    method = "PATCH",
    url = rrset_path(zone, name),
    headers = headers(token),
    json = { records = records },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok and response.status ~= 204 then return fail("desec delete rrset failed", response) end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local token = lactssl.cfg.string(ctx.config or {}, "desec_token", "")
  if token == "" then return nil, "desec token is required" end
  return present(ctx, token)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local token = lactssl.cfg.string(ctx.config or {}, "desec_token", "")
  if token == "" then return nil, "desec token is required" end
  return cleanup(ctx, token)
end

return plugin
