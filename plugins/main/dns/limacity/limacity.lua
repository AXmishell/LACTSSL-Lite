-- lactssl-plugin-files: {"i18n.json":"1170424e1ff03e68b74851f9f893ea0c72b6c1696068fc007aed9b87c29c8061","plugin.json":"faba1c2e7e8cf3ddff07ec2ec6f0ac823ff64b6bbfaf88315d9d15281b1f0d2c"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "limacity",
  name = "Lima-City",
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
            key = "limacity_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "limacity",
        name = "Lima-City",
      },
    },
  },
}

local BASE = "https://www.lima-city.de/usercp"
local TTL = 60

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

local function id_str(value)
  local number = tonumber(value)
  if not number then return tostring(value or "") end
  return string.format("%.0f", number)
end

local function headers(key)
  return {
    ["Authorization"] = lactssl.util.basic_auth("api", key),
    ["Accept"] = "application/json",
  }
end

local function list_domains(key)
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE .. "/domains.json",
    headers = headers(key),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("limacity list domains failed", response) end

  local data, decodeErr = lactssl.json.decode(response.body)
  if decodeErr then return nil, "limacity domains response is invalid: " .. tostring(decodeErr) end
  if type(data) ~= "table" or type(data.domains) ~= "table" then
    return nil, "limacity domains response is invalid"
  end
  return data.domains
end

local function domain_name(domain)
  local name = strip_dot(domain.unicode_fqdn or "")
  if name == "" then
    local base = strip_dot(domain.domain or "")
    local tld = strip_dot(domain.tld or "")
    if base ~= "" and tld ~= "" then
      name = base .. "." .. tld
    elseif base ~= "" then
      name = base
    end
  end
  return name
end

local function find_domain(key, fqdn)
  local domains, err = list_domains(key)
  if not domains then return nil, err end
  local target = lower(fqdn)
  local matched, matchedName
  for _, domain in ipairs(domains) do
    local name = domain_name(domain)
    local lowered = lower(name)
    if lowered ~= "" and (target == lowered or lactssl.util.has_suffix(target, "." .. lowered)) then
      if not matched or #lowered > #matchedName then
        matched = domain
        matchedName = lowered
      end
    end
  end
  if not matched then
    return nil, "limacity could not find a managed domain for " .. strip_dot(fqdn)
  end
  return matched, matchedName
end

local function relative_name(fqdn, zone)
  local name = strip_dot(fqdn)
  if name == zone then return "@" end
  return string.sub(name, 1, #name - #zone - 1)
end

local function list_records(key, domainID)
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE .. "/domains/" .. id_str(domainID) .. "/records.json",
    headers = headers(key),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("limacity list records failed", response) end

  local data, decodeErr = lactssl.json.decode(response.body)
  if decodeErr then return nil, "limacity records response is invalid: " .. tostring(decodeErr) end
  if type(data) ~= "table" then return nil, "limacity records response is invalid" end
  return data.records or {}
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local key = lactssl.cfg.string(ctx.config or {}, "limacity_api_key", "")
  if key == "" then return nil, "limacity api_key is required" end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local domain, zone = find_domain(key, fqdn)
  if not domain then return nil, zone end

  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE .. "/domains/" .. id_str(domain.id) .. "/records.json",
    headers = headers(key),
    json = {
      nameserver_record = {
        name = relative_name(fqdn, zone),
        content = challenge.value,
        ttl = TTL,
        type = "TXT",
      },
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("limacity create record failed", response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local key = lactssl.cfg.string(ctx.config or {}, "limacity_api_key", "")
  if key == "" then return nil, "limacity api_key is required" end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local domain, zoneErr = find_domain(key, fqdn)
  if not domain then return nil, zoneErr end

  local records, err = list_records(key, domain.id)
  if not records then return nil, err end

  local quoted = '"' .. challenge.value .. '"'
  for _, record in ipairs(records) do
    if record.type == "TXT" and (record.content == challenge.value or record.content == quoted) then
      local response, deleteErr = lactssl.http.request({
        method = "DELETE",
        url = BASE .. "/domains/" .. id_str(domain.id) .. "/records/" .. id_str(record.id),
        headers = headers(key),
        timeout_ms = 30000,
      })
      if deleteErr then return nil, deleteErr end
      if not response.ok and response.status ~= 404 then
        return fail("limacity delete record failed", response)
      end
      return true
    end
  end

  lactssl.log.debug("limacity: no matching TXT record for " .. fqdn)
  return true
end

return plugin
