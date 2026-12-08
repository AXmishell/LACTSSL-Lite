-- lactssl-plugin-files: {"i18n.json":"7008bb5eab50b185738db2e7ea18ed2f387cd474b54ee1f998ee3f1ae79fcb85","plugin.json":"1b6747d7d710dcb1cb1134d55c5328efc08984159b6f4f5fd61330bd6a5a2a89"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "gravity",
  name = "Gravity",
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
            key = "gravity_username",
            label = "",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "gravity_password",
            label = "",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "gravity_server_url",
            label = "Server URL",
            required = true,
            type = "text",
          },
        },
        id = "gravity",
        name = "Gravity",
      },
    },
  },
}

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
    return nil, "gravity " .. action .. " returned invalid JSON"
  end
  return data
end

local function config(ctx)
  local cfg = ctx.config or {}
  local username = lactssl.cfg.string(cfg, "gravity_username", "")
  local password = lactssl.cfg.string(cfg, "gravity_password", "")
  local serverURL = trim(lactssl.cfg.string(cfg, "gravity_server_url", ""))
  if username == "" or password == "" then
    return nil, nil, nil, "gravity username and password are required"
  end
  if serverURL == "" then return nil, nil, nil, "gravity server url is required" end
  serverURL = (string.gsub(serverURL, "/+$", ""))
  return username, password, serverURL
end

local function cookie_from(response)
  local header = response.headers and response.headers["set-cookie"] or ""
  if header == "" then return "" end
  local pair = string.match(header, "^%s*([^;,]+)")
  return pair or ""
end

local function login(ctx)
  local username, password, serverURL, err = config(ctx)
  if not username then return nil, nil, err end

  local response, requestErr = lactssl.http.request({
    method = "POST",
    url = serverURL .. "/api/v1/auth/login",
    headers = { ["Accept"] = "application/json" },
    json = { username = username, password = password },
    timeout_ms = 30000,
  })
  if requestErr then return nil, nil, requestErr end
  if not response.ok then
    return nil, nil, "gravity login failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "login")
  if not data then return nil, nil, decodeErr end
  if data.successful == false then
    return nil, nil, "gravity login failed: " .. describe(response)
  end

  local cookie = cookie_from(response)
  if cookie == "" then
    return nil, nil, "gravity login did not return a session cookie"
  end
  return serverURL, cookie
end

local function request(serverURL, cookie, method, path, payload, query)
  local options = {
    method = method,
    url = serverURL .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Cookie"] = cookie,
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
  local values = data.zones
  if type(values) ~= "table" then values = data end
  if type(values) ~= "table" then return {} end
  local out = {}
  for _, zone in ipairs(values) do
    if type(zone) == "table" then out[#out + 1] = zone end
  end
  return out
end

local function find_zone(serverURL, cookie, fqdn)
  local lastErr
  for _, candidate in ipairs(candidates(fqdn)) do
    local response, err = request(serverURL, cookie, "GET", "/api/v1/dns/zones", nil, { name = candidate })
    if err then
      lastErr = err
    elseif response.ok then
      local data, decodeErr = decode(response, "list zones")
      if not data then return nil, decodeErr end
      for _, zone in ipairs(zones_of(data)) do
        if lower(zone.name or "") == candidate then return tostring(zone.name) end
      end
    elseif response.status ~= 404 then
      lastErr = "list zones failed: " .. describe(response)
    end
  end
  return nil, "gravity could not find a zone for " .. lower(fqdn) .. (lastErr and (": " .. lastErr) or "")
end

local function subdomain(fqdn, zone)
  local name = lower(fqdn)
  local suffix = "." .. lower(zone)
  if string.sub(name, -#suffix) == suffix then
    return string.sub(name, 1, #name - #suffix)
  end
  return name
end

local function new_uid()
  local hex = lactssl.crypto.random_hex(16)
  return string.sub(hex, 1, 8) .. "-" .. string.sub(hex, 9, 12) .. "-"
    .. string.sub(hex, 13, 16) .. "-" .. string.sub(hex, 17, 20) .. "-"
    .. string.sub(hex, 21, 32)
end

local function records_of(data)
  if type(data) ~= "table" then return {} end
  local values = data.records
  if type(values) ~= "table" then values = data end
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
  local serverURL, cookie, loginErr = login(ctx)
  if not serverURL then return nil, loginErr end

  local zone, zoneErr = find_zone(serverURL, cookie, challenge.fqdn)
  if not zone then return nil, zoneErr end
  local sub = subdomain(challenge.fqdn, zone)
  local uid = new_uid()

  local response, err = request(serverURL, cookie, "POST", "/api/v1/dns/zones/records", {
    data = challenge.value,
    hostname = sub,
    type = "TXT",
    uid = uid,
  }, { zone = zone, hostname = sub, uid = uid })
  if err then return nil, err end
  if not response.ok then
    return nil, "gravity create record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local serverURL, cookie, loginErr = login(ctx)
  if not serverURL then return nil, loginErr end

  local zone, zoneErr = find_zone(serverURL, cookie, challenge.fqdn)
  if not zone then return nil, zoneErr end
  local sub = subdomain(challenge.fqdn, zone)

  local response, err = request(serverURL, cookie, "GET", "/api/v1/dns/zones/records", nil, {
    zone = zone,
    hostname = sub,
    type = "TXT",
  })
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "gravity list records failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list records")
  if not data then return nil, decodeErr end

  for _, record in ipairs(records_of(data)) do
    if string.upper(tostring(record.type or "")) == "TXT"
      and tostring(record.data or "") == challenge.value
      and trim(record.uid or "") ~= "" then
      local deleted, deleteErr = request(serverURL, cookie, "DELETE", "/api/v1/dns/zones/records", nil, {
        zone = zone,
        hostname = tostring(record.hostname or sub),
        uid = tostring(record.uid),
        type = "TXT",
      })
      if deleteErr then return nil, deleteErr end
      if deleted.status ~= 404 and not deleted.ok then
        return nil, "gravity delete record failed: " .. describe(deleted)
      end
    end
  end
  return true
end

return plugin
