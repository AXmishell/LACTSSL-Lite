-- lactssl-plugin-files: {"i18n.json":"779d7c5b7949756c576143c22707dfa2842d6cd61bebc0babbc6cf97a38c069b","plugin.json":"1b8a14ccf525b58621e63486ad97e0bc80510e69851467b5b147a4c6f8996955"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "gigahostno",
  name = "Gigahost.no",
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
            key = "gigahostno_username",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "gigahostno_password",
            label = "",
            label_key = "meta.field.password.label",
            secret = true,
            type = "password",
          },
          {
            key = "gigahostno_secret",
            label = "",
            label_key = "meta.field.api_secret.label",
            secret = true,
            type = "password",
          },
        },
        id = "gigahostno",
        name = "Gigahost.no",
      },
    },
  },
}

local BASE_URL = "https://api.gigahost.no/api/v0"
local TTL = 120

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function unfqdn(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function lower(value)
  return string.lower(unfqdn(value))
end

local function describe(response)
  local body = trim(response and response.body or "")
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(body, 300)
end

local function decode(response, action)
  if response.body == nil or trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "gigahostno " .. action .. " returned invalid JSON"
  end
  return data
end

local function credentials(ctx)
  local cfg = ctx.config or {}
  return lactssl.cfg.string(cfg, "gigahostno_username", ""),
    lactssl.cfg.string(cfg, "gigahostno_password", ""),
    lactssl.cfg.string(cfg, "gigahostno_secret", "")
end

local function authenticate(ctx)
  local username, password, secret = credentials(ctx)
  if username == "" or password == "" then
    return nil, "gigahostno username and password are required"
  end

  local body = { username = username, password = password }
  if secret ~= "" then
    local code, err = lactssl.otp.totp(secret, 6, 30)
    if not code then return nil, "gigahostno generate TOTP failed: " .. tostring(err) end
    body.code = tonumber(code)
  end

  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE_URL .. "/authenticate",
    headers = { ["Accept"] = "application/json" },
    json = body,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "gigahostno authenticate failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "authenticate")
  if not data then return nil, decodeErr end
  local token = data.data and data.data.token
  if token == nil or trim(token) == "" then
    return nil, "gigahostno authenticate did not return a token"
  end
  return tostring(token)
end

local function request(token, method, path, payload, query)
  local options = {
    method = method,
    url = BASE_URL .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. token,
    },
    timeout_ms = 30000,
  }
  if query ~= nil then options.query = query end
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function candidates(fqdn)
  local name = lower(fqdn)
  local out = {}
  local start = 1
  while true do
    local candidate = string.sub(name, start)
    if candidate == "" then break end
    out[#out + 1] = candidate
    local dot = string.find(name, ".", start, true)
    if not dot then break end
    start = dot + 1
  end
  return out
end

local function zones_of(data)
  if type(data) ~= "table" then return {} end
  local values = data
  if type(data.data) == "table" then values = data.data end
  if type(values) ~= "table" then return {} end
  local out = {}
  for _, zone in ipairs(values) do
    if type(zone) == "table" then out[#out + 1] = zone end
  end
  return out
end

local function find_zone(token, fqdn)
  local response, err = request(token, "GET", "/dns/zones", nil)
  if err then return nil, err end
  if not response.ok then return nil, "gigahostno list zones failed: " .. describe(response) end
  local data, decodeErr = decode(response, "list zones")
  if not data then return nil, decodeErr end
  local zones = zones_of(data)

  for _, candidate in ipairs(candidates(fqdn)) do
    for _, zone in ipairs(zones) do
      local active = zone.zone_active
      local enabled = active == nil
        or tostring(active) == "1"
        or string.lower(tostring(active)) == "true"
      if enabled and lower(zone.zone_name or "") == candidate then
        return zone
      end
    end
  end
  return nil, "gigahostno could not find a zone for " .. lower(fqdn)
end

local function subdomain(fqdn, zoneName)
  local name = lower(fqdn)
  local zone = lower(zoneName)
  if name == zone then return "@" end
  local suffix = "." .. zone
  if string.sub(name, -#suffix) == suffix then
    return string.sub(name, 1, #name - #suffix)
  end
  return name
end

local function records_of(data)
  if type(data) ~= "table" then return {} end
  local values = data
  if type(data.data) == "table" then values = data.data end
  if type(values) ~= "table" then return {} end
  local out = {}
  for _, record in ipairs(values) do
    if type(record) == "table" then out[#out + 1] = record end
  end
  return out
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local token, authErr = authenticate(ctx)
  if not token then return nil, authErr end

  local zone, zoneErr = find_zone(token, challenge.fqdn)
  if not zone then return nil, zoneErr end
  local sub = subdomain(challenge.fqdn, zone.zone_name)
  local zoneID = tostring(zone.zone_id or "")

  local response, err = request(token, "POST", "/dns/zones/" .. lactssl.encoding.url_path_escape(zoneID) .. "/records", {
    record_name = sub,
    record_type = "TXT",
    record_value = challenge.value,
    record_ttl = TTL,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "gigahostno create record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local token, authErr = authenticate(ctx)
  if not token then return nil, authErr end

  local zone, zoneErr = find_zone(token, challenge.fqdn)
  if not zone then return nil, zoneErr end
  local sub = subdomain(challenge.fqdn, zone.zone_name)
  local zoneID = tostring(zone.zone_id or "")
  local recordsPath = "/dns/zones/" .. lactssl.encoding.url_path_escape(zoneID) .. "/records"

  local response, err = request(token, "GET", recordsPath, nil)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "gigahostno list records failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list records")
  if not data then return nil, decodeErr end

  for _, record in ipairs(records_of(data)) do
    local recordValue = tostring(record.record_value or "")
    if string.upper(tostring(record.record_type or "")) == "TXT"
      and lower(record.record_name or "") == sub
      and (recordValue == challenge.value or recordValue == '"' .. challenge.value .. '"')
      and trim(record.record_id or "") ~= "" then
      local deleted, deleteErr = request(token, "DELETE",
        recordsPath .. "/" .. lactssl.encoding.url_path_escape(tostring(record.record_id)),
        nil,
        { name = sub, type = "TXT" })
      if deleteErr then return nil, deleteErr end
      if deleted.status ~= 404 and not deleted.ok then
        return nil, "gigahostno delete record failed: " .. describe(deleted)
      end
      return true
    end
  end
  return true
end

return plugin
