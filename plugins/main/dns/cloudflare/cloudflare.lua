-- lactssl-plugin-files: {"i18n.json":"b214914f349bcab36da0cbf8612ab9f6f1e309309cfc02d3ee1281e631c89c20","icon.svg":"32876bda81542203316d67b9623818ac60986897cac79f70e03e8f31f7b7f160","plugin.json":"595b308d5fbe3f0d9779400c822b0d07e0269b27eceae4807d9a2bede3c4cab0"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "cloudflare",
  name = "Cloudflare",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "dns.provider", version = "1", methods = { "present", "cleanup" } },
    { name = "dns.records", version = "1", methods = { "present", "cleanup" } },
  },
  permissions = { "dns:write", "network:https", "network:http" },
  metadata = {
    providers = {
      {
        id = "cloudflare",
        name = "Cloudflare",
        fields = {
          { key = "api_token", label_key = "meta.field.api_token.label", type = "password", secret = true, help_key = "meta.field.api_token.help" },
          { key = "email", label_key = "meta.field.email.label", type = "text", help_key = "meta.field.email.help" },
          { key = "api_key", label_key = "meta.field.api_key.label", type = "password", secret = true, help_key = "meta.field.api_key.help" },
          { key = "base_url", label_key = "meta.field.base_url.label", type = "text", placeholder_key = "meta.field.base_url.placeholder", help_key = "meta.field.base_url.help" },
        },
      },
    },
  },
}

local DEFAULT_BASE = "https://api.cloudflare.com/client/v4"
local TTL = 120

local function strip_dot(value)
  value = lactssl.util.trim(value or "")
  if value == "" then return "" end
  return (string.gsub(value, "%.$", ""))
end

local function suffixes(fqdn)
  local labels = {}
  for label in string.gmatch(strip_dot(fqdn), "[^.]+") do labels[#labels + 1] = label end
  local out = {}
  for index = 1, #labels do
    local name = table.concat(labels, ".", index, #labels)
    local first = string.match(name, "^[^.]+") or ""
    if string.sub(first, 1, 1) ~= "_" and string.find(name, ".", 1, true) then
      out[#out + 1] = name
    end
  end
  return out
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
  local base = lactssl.util.trim(lactssl.cfg.string(cfg, "base_url", ""))
  if base == "" then base = DEFAULT_BASE end
  base = string.gsub(base, "/+$", "")
  local headers = { ["Accept"] = "application/json" }
  local token = lactssl.cfg.string(cfg, "api_token", "")
  if token ~= "" then
    headers["Authorization"] = "Bearer " .. token
  else
    local email = lactssl.cfg.string(cfg, "email", "")
    local key = lactssl.cfg.string(cfg, "api_key", "")
    if email == "" or key == "" then
      return nil, "cloudflare requires an api_token or email together with api_key"
    end
    headers["X-Auth-Email"] = email
    headers["X-Auth-Key"] = key
  end
  return { base = base, headers = headers }
end

local function find_zone(client, fqdn)
  for _, candidate in ipairs(suffixes(fqdn)) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = client.base .. "/zones",
      query = { name = candidate, per_page = "50" },
      headers = client.headers,
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if not response.ok then return nil, "cloudflare zone lookup failed: " .. describe(response) end
    local data = decode(response) or {}
    local zones = data.result
    if type(zones) == "table" then
      if #zones == 1 and zones[1].id then
        return { id = zones[1].id, name = zones[1].name or candidate }
      elseif #zones > 1 then
        return nil, "cloudflare zone lookup is ambiguous for " .. candidate
      end
    end
  end
  return nil, "cloudflare zone not found for " .. strip_dot(fqdn)
end

local function list_records(client, zone, fqdn, record_type)
  local response, err = lactssl.http.request({
    method = "GET",
    url = client.base .. "/zones/" .. segment(zone.id) .. "/dns_records",
    query = { type = record_type, name = strip_dot(fqdn), per_page = "100" },
    headers = client.headers,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "cloudflare list records failed: " .. describe(response) end
  local data = decode(response) or {}
  return data.result or {}
end

local function unquote(value)
  local text = tostring(value or "")
  text = string.gsub(text, '^"', "")
  text = string.gsub(text, '"$', "")
  return text
end

local function resolve(ctx)
  local client, err = client_of(ctx.config or {})
  if not client then return nil, err end
  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(client, challenge.fqdn)
  if not zone then return nil, zoneErr end
  return { client = client, challenge = challenge, zone = zone }
end

local function record_value(record_type, value)
  if string.upper(record_type) == "CNAME" then
    return strip_dot(value)
  end
  return '"' .. value .. '"'
end

local function same_record_value(record_type, actual, expected)
  if string.upper(record_type) == "CNAME" then
    return strip_dot(actual) == strip_dot(expected)
  end
  return unquote(actual) == expected
end

function plugin.present(ctx)
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local recordType = string.upper(state.challenge.type or "TXT")
  local response, err = lactssl.http.request({
    method = "POST",
    url = state.client.base .. "/zones/" .. segment(state.zone.id) .. "/dns_records",
    headers = state.client.headers,
    json = {
      type = recordType,
      name = strip_dot(state.challenge.fqdn),
      content = record_value(recordType, state.challenge.value),
      ttl = TTL,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "cloudflare create record failed: " .. describe(response) end
  return true
end

function plugin.cleanup(ctx)
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local recordType = string.upper(state.challenge.type or "TXT")
  local records, err = list_records(state.client, state.zone, state.challenge.fqdn, recordType)
  if not records then return nil, err end
  local deleted = 0
  for _, record in ipairs(records) do
    if same_record_value(recordType, record.content, state.challenge.value) then
      local response, httpErr = lactssl.http.request({
        method = "DELETE",
        url = state.client.base .. "/zones/" .. segment(state.zone.id) .. "/dns_records/" .. segment(record.id),
        headers = state.client.headers,
        timeout_ms = 30000,
      })
      if httpErr then return nil, httpErr end
      if not response.ok and response.status ~= 404 then
        return nil, "cloudflare delete record failed: " .. describe(response)
      end
      deleted = deleted + 1
    end
  end
  if deleted == 0 then
    lactssl.log.debug("cloudflare: no " .. recordType .. " record matched " .. strip_dot(state.challenge.fqdn))
  end
  return true
end

return plugin
