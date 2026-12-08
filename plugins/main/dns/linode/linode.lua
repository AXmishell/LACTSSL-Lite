-- lactssl-plugin-files: {"i18n.json":"2758c39ec2d44b58ae971d52a5c75d418fcbfa5dbe6b3cee46d4b115051c46df","icon.svg":"e8f55bf6a20a0464180c1d4453c5b8753e085f6276069bd7ac865071ba810290","plugin.json":"99a9f26543b06b00259f8940cb13041ba02835abd468e3178b16ae5f737ea61c"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "linode",
  name = "Linode",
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
            key = "token",
            label = "",
            label_key = "meta.field.token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "linode",
        name = "Linode",
      },
    },
  },
}

local BASE = "https://api.linode.com/v4"
local TTL = 300
local PAGE_SIZE = 500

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

local function headers(token, filter)
  local out = {
    ["Authorization"] = "Bearer " .. token,
    ["Accept"] = "application/json",
  }
  if filter then out["X-Filter"] = filter end
  return out
end

local function decode_body(response, label)
  local data, err = lactssl.json.decode(response.body)
  if err then return nil, label .. " response is invalid: " .. tostring(err) end
  if type(data) ~= "table" then return nil, label .. " response is invalid" end
  return data
end

local function list_domains(token)
  local domains = {}
  local page = 1
  while page <= 20 do
    local response, err = lactssl.http.request({
      method = "GET",
      url = BASE .. "/domains",
      headers = headers(token),
      query = { page = tostring(page), page_size = tostring(PAGE_SIZE) },
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if not response.ok then return fail("linode list domains failed", response) end

    local data, decodeErr = decode_body(response, "linode domains")
    if not data then return nil, decodeErr end
    if type(data.data) == "table" then
      for _, domain in ipairs(data.data) do domains[#domains + 1] = domain end
    end
    local pages = tonumber(data.pages) or 1
    if page >= pages then break end
    page = page + 1
  end
  return domains
end

local function find_zone(token, fqdn)
  local domains, err = list_domains(token)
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
    return nil, "linode could not find a managed domain for " .. strip_dot(fqdn)
  end
  return matched, matchedName
end

local function list_txt_records(token, domainID)
  local records = {}
  local page = 1
  while page <= 20 do
    local response, err = lactssl.http.request({
      method = "GET",
      url = BASE .. "/domains/" .. id_str(domainID) .. "/records",
      headers = headers(token, '{"type":"TXT"}'),
      query = { page = tostring(page), page_size = tostring(PAGE_SIZE) },
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if response.status == 404 then return records end
    if not response.ok then return fail("linode list records failed", response) end

    local data, decodeErr = decode_body(response, "linode records")
    if not data then return nil, decodeErr end
    if type(data.data) == "table" then
      for _, record in ipairs(data.data) do records[#records + 1] = record end
    end
    local pages = tonumber(data.pages) or 1
    if page >= pages then break end
    page = page + 1
  end
  return records
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local token = lactssl.cfg.string(ctx.config or {}, "token", "")
  if token == "" then return nil, "linode token is required" end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(token, fqdn)
  if not zone then return nil, zoneErr end

  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE .. "/domains/" .. id_str(zone.id) .. "/records",
    headers = headers(token),
    json = {
      name = fqdn,
      target = challenge.value,
      ttl_sec = TTL,
      type = "TXT",
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("linode create record failed", response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local token = lactssl.cfg.string(ctx.config or {}, "token", "")
  if token == "" then return nil, "linode token is required" end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(token, fqdn)
  if not zone then return nil, zoneErr end

  local records, err = list_txt_records(token, zone.id)
  if not records then return nil, err end

  local subdomain = fqdn
  local zoneName = lower(zone.domain or "")
  if zoneName ~= "" and #fqdn > #zoneName then
    subdomain = string.sub(fqdn, 1, #fqdn - #zoneName - 1)
  end

  for _, record in ipairs(records) do
    local name = strip_dot(record.name or "")
    if (name == fqdn or name == subdomain) and record.target == challenge.value then
      local response, deleteErr = lactssl.http.request({
        method = "DELETE",
        url = BASE .. "/domains/" .. id_str(zone.id) .. "/records/" .. id_str(record.id),
        headers = headers(token),
        timeout_ms = 30000,
      })
      if deleteErr then return nil, deleteErr end
      if not response.ok and response.status ~= 404 then
        return fail("linode delete record failed", response)
      end
      return true
    end
  end

  lactssl.log.debug("linode: no matching TXT record for " .. fqdn)
  return true
end

return plugin
