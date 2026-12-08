-- lactssl-plugin-files: {"i18n.json":"238eba20fad419c060c600376395aa3f5bc44e5164b38f8723be439d190b2fb5","plugin.json":"eb4360764aad7e3252519163fee84d8c050622faa48df58a0482a8fbbc082942"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "mijnhost",
  name = "mijn.host",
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
            key = "mijnhost_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "mijnhost",
        name = "mijn.host",
      },
    },
  },
}

local BASE = "https://mijn.host/api/v2"
local TTL = 120

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return string.gsub(trim(value), "%.$", "")
end

local function lower(value)
  return string.lower(strip_dot(value))
end

local function fail(prefix, response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  return nil, prefix .. ": HTTP " .. tostring(response and response.status or 0) .. " " .. body
end

local function headers(key)
  return {
    ["API-Key"] = key,
    ["Accept"] = "application/json",
  }
end

local function list_domains(key)
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE .. "/domains",
    headers = headers(key),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("mijnhost list domains failed", response) end

  local data, decodeErr = lactssl.json.decode(response.body)
  if decodeErr or type(data) ~= "table" then
    return nil, "mijnhost domains response is invalid: " .. tostring(decodeErr)
  end
  if type(data.data) ~= "table" or type(data.data.domains) ~= "table" then
    return nil, "mijnhost domains response is invalid"
  end
  return data.data.domains
end

local function find_zone(key, fqdn)
  local domains, err = list_domains(key)
  if not domains then return nil, err end

  local target = lower(fqdn)
  local matched, matchedName
  for _, domain in ipairs(domains) do
    local name = lower(domain.domain or "")
    if name ~= "" and (target == name or lactssl.util.has_suffix(target, "." .. name)) then
      if not matched or #name > #matchedName then
        matched = domain
        matchedName = name
      end
    end
  end
  if not matched then
    return nil, "mijnhost could not find a managed domain for " .. strip_dot(fqdn)
  end
  return matched, matchedName
end

local function relative_name(fqdn, zone)
  if fqdn == zone then return "@" end
  return string.sub(fqdn, 1, #fqdn - #zone - 1)
end

local function dns_url(zone)
  return BASE .. "/domains/" .. lactssl.encoding.url_path_escape(zone) .. "/dns"
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local key = lactssl.cfg.string(ctx.config or {}, "mijnhost_api_key", "")
  if key == "" then return nil, "mijnhost api_key is required" end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local domain, zone = find_zone(key, fqdn)
  if not domain then return nil, zone end

  local response, err = lactssl.http.request({
    method = "PATCH",
    url = dns_url(zone),
    headers = headers(key),
    json = {
      record = {
        type = "TXT",
        name = relative_name(fqdn, zone),
        value = challenge.value,
        ttl = TTL,
      },
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("mijnhost update record failed", response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local key = lactssl.cfg.string(ctx.config or {}, "mijnhost_api_key", "")
  if key == "" then return nil, "mijnhost api_key is required" end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local domain, zone = find_zone(key, fqdn)
  if not domain then return nil, zone end

  local response, err = lactssl.http.request({
    method = "DELETE",
    url = dns_url(zone),
    headers = headers(key),
    json = {
      record = {
        type = "TXT",
        name = relative_name(fqdn, zone),
        value = challenge.value,
      },
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if response.ok then return true end
  if response.status == 404 then return true end

  local body = string.lower(trim(response.body or ""))
  if string.find(body, "not found", 1, true) or string.find(body, "does not exist", 1, true)
    or string.find(body, "notexist", 1, true) then
    lactssl.log.debug("mijnhost: record already absent for " .. fqdn)
    return true
  end
  return fail("mijnhost delete record failed", response)
end

return plugin
