-- lactssl-plugin-files: {"i18n.json":"75f86feed73a952e9b17c26f6581530f6027ddb10ba9fb74183d94ed5cf481c5","icon.svg":"745a4ede10c9f21a20e7fb3695573a457eab1883c3fd39e971a0cb058ec357ae","plugin.json":"d47720816d57877aec14cc3f86b204d933385ca5c9b77c954c260089684d16cf"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "vultr",
  name = "Vultr",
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
            key = "api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "vultr",
        name = "Vultr",
      },
    },
  },
}

local BASE_URL = "https://api.vultr.com/v2"
local TTL = 120
local PER_PAGE = 25

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function lower(value)
  return string.lower(strip_dot(value))
end

local function describe(response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return body
end

local function decode(response, action)
  if response == nil or response.body == nil or trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "vultr " .. action .. " returned invalid JSON"
  end
  return data
end

local function api_key(ctx)
  local key = trim(lactssl.cfg.string((ctx and ctx.config) or {}, "api_key", ""))
  if key == "" then return nil, "vultr missing credentials: API key" end
  return key
end

local function call(ctx, method, path, query, payload)
  local key, err = api_key(ctx)
  if not key then return nil, err end

  local options = {
    method = method,
    url = BASE_URL .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. key,
    },
    timeout_ms = 30000,
  }
  if query ~= nil then options.query = query end
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function get_hosted_zone(ctx, domain)
  local name = lower(domain)
  local hosted = ""
  local cursor = nil
  while true do
    local query = { per_page = tostring(PER_PAGE) }
    if cursor and cursor ~= "" then query.cursor = cursor end
    local response, err = call(ctx, "GET", "/domains", query, nil)
    if err then return nil, err end
    if not response.ok then
      return nil, "vultr list domains failed: " .. describe(response)
    end
    local data, decodeErr = decode(response, "list domains")
    if not data then return nil, decodeErr end
    if type(data.domains) == "table" then
      for _, item in ipairs(data.domains) do
        if type(item) == "table" and item.domain then
          local candidate = lower(item.domain)
          if lactssl.util.has_suffix(name, candidate) and #candidate > #hosted then
            hosted = candidate
          end
        end
      end
    end
    if name == hosted then break end
    local next_cursor = nil
    if type(data.meta) == "table" and type(data.meta.links) == "table" then
      next_cursor = data.meta.links.next
    end
    if next_cursor == nil or trim(next_cursor) == "" then break end
    cursor = trim(next_cursor)
  end
  if hosted == "" then return nil, "vultr no matching domain found for " .. name end
  return hosted
end

local function subdomain_of(fqdn, zone)
  local suffix = "." .. zone
  if lactssl.util.has_suffix(fqdn, suffix) then
    return string.sub(fqdn, 1, #fqdn - #suffix)
  end
  return fqdn
end

local function unquote(value)
  return (string.gsub(trim(value), '^"(.*)"$', "%1"))
end

local function list_records(ctx, zone)
  local records = {}
  local cursor = nil
  while true do
    local query = { per_page = tostring(PER_PAGE) }
    if cursor and cursor ~= "" then query.cursor = cursor end
    local response, err = call(ctx, "GET",
      "/domains/" .. lactssl.encoding.url_path_escape(zone) .. "/records", query, nil)
    if err then return nil, err end
    if not response.ok then
      return nil, "vultr list records failed: " .. describe(response)
    end
    local data, decodeErr = decode(response, "list records")
    if not data then return nil, decodeErr end
    if type(data.records) == "table" then
      for _, record in ipairs(data.records) do records[#records + 1] = record end
    end
    local next_cursor = nil
    if type(data.meta) == "table" and type(data.meta.links) == "table" then
      next_cursor = data.meta.links.next
    end
    if next_cursor == nil or trim(next_cursor) == "" then break end
    cursor = trim(next_cursor)
  end
  return records
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local key, keyErr = api_key(ctx)
  if not key then return nil, keyErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone, zoneErr = get_hosted_zone(ctx, ctx.domain or fqdn)
  if not zone then return nil, zoneErr end
  local subdomain = subdomain_of(fqdn, zone)

  local records = list_records(ctx, zone)
  if records then
    for _, record in ipairs(records) do
      if type(record) == "table"
        and string.upper(tostring(record.type or "")) == "TXT"
        and tostring(record.name or "") == subdomain
        and unquote(record.data or "") == challenge.value then
        return true
      end
    end
  end

  local response, err = call(ctx, "POST",
    "/domains/" .. lactssl.encoding.url_path_escape(zone) .. "/records", nil, {
      name = subdomain,
      type = "TXT",
      data = '"' .. challenge.value .. '"',
      ttl = TTL,
      priority = 0,
    })
  if err then return nil, err end
  if not response.ok then
    return nil, "vultr create record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local key, keyErr = api_key(ctx)
  if not key then return nil, keyErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone, zoneErr = get_hosted_zone(ctx, ctx.domain or fqdn)
  if not zone then
    lactssl.log.debug("vultr: hosted zone not found for " .. fqdn .. ": " .. tostring(zoneErr))
    return true
  end
  local subdomain = subdomain_of(fqdn, zone)

  local records, listErr = list_records(ctx, zone)
  if not records then return nil, listErr end

  for _, record in ipairs(records) do
    if type(record) == "table"
      and string.upper(tostring(record.type or "")) == "TXT"
      and tostring(record.name or "") == subdomain
      and unquote(record.data or "") == challenge.value
      and record.id ~= nil then
      local response, err = call(ctx, "DELETE",
        "/domains/" .. lactssl.encoding.url_path_escape(zone)
          .. "/records/" .. lactssl.encoding.url_path_escape(tostring(record.id)), nil, nil)
      if err then return nil, err end
      if response.status ~= 404 and not response.ok then
        return nil, "vultr delete record failed: " .. describe(response)
      end
    end
  end
  return true
end

return plugin
