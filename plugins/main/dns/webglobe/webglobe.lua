-- lactssl-plugin-files: {"i18n.json":"59c933384adfb11124e883086a4af626587f5ea50136a7f4907cd9ca495f8fa9","plugin.json":"b78d1a605bfad9f7aa0bef7ac86f9d5c0f231dd9b0cbbf7347b28fd6504ac685"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "webglobe",
  name = "Webglobe",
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
            key = "webglobe_login",
            label = "Username",
            required = true,
            type = "text",
          },
          {
            key = "webglobe_api_key",
            label = "API token",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "webglobe",
        name = "Webglobe",
      },
    },
  },
}

local BASE_URL = "https://api.webglobe.com"
local TTL = 120

local cached_session = nil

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
    return nil, "webglobe " .. action .. " returned invalid JSON"
  end
  return data
end

local function credentials(ctx)
  local cfg = (ctx and ctx.config) or {}
  local login = trim(lactssl.cfg.string(cfg, "webglobe_login", ""))
  local token = trim(lactssl.cfg.string(cfg, "webglobe_api_key", ""))
  if login == "" or token == "" then
    return nil, "webglobe missing login or API token"
  end
  return { login = login, token = token }
end

local function login(ctx)
  if cached_session and cached_session ~= "" then return cached_session end

  local cred, err = credentials(ctx)
  if not cred then return nil, err end

  local response, requestErr = lactssl.http.request({
    method = "POST",
    url = BASE_URL .. "/auth/login",
    headers = { ["Accept"] = "application/json" },
    json = { login = cred.login, token = cred.token },
    timeout_ms = 30000,
  })
  if requestErr then return nil, requestErr end
  if not response.ok then
    return nil, "webglobe login failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "login")
  if not data then return nil, decodeErr end
  if data.success == false then
    return nil, "webglobe login failed: " .. describe(response)
  end
  local session = nil
  if type(data.data) == "table" then session = data.data.token end
  if session == nil or trim(session) == "" then
    return nil, "webglobe login returned no token"
  end
  cached_session = trim(session)
  return cached_session
end

local function call(ctx, method, path, payload)
  local session, err = login(ctx)
  if not session then return nil, err end

  local options = {
    method = method,
    url = BASE_URL .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. session,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function find_zone(ctx, fqdn)
  local candidate = fqdn
  while true do
    local response, err = call(ctx, "GET", "/domains/" .. lactssl.encoding.url_path_escape(candidate), nil)
    if err then return nil, err end
    if response.status == 401 or response.status == 403 then
      return nil, "webglobe get domain failed: " .. describe(response)
    end
    if response.ok then
      local data = decode(response, "get domain")
      if type(data) == "table" and data.success ~= false and type(data.data) == "table" then
        local zone = data.data
        if zone.domain_id ~= nil and trim(zone.domain or "") ~= "" then
          return { id = zone.domain_id, domain = lower(zone.domain) }
        end
      end
    end

    local dot = string.find(candidate, ".", 1, true)
    if not dot then break end
    candidate = string.sub(candidate, dot + 1)
  end
  return nil, "webglobe could not find a zone for " .. fqdn
end

local function subdomain_of(fqdn, zone)
  local suffix = "." .. zone
  if lactssl.util.has_suffix(fqdn, suffix) then
    return string.sub(fqdn, 1, #fqdn - #suffix)
  end
  return fqdn
end

local function list_records(ctx, domain_id)
  local response, err = call(ctx, "GET",
    "/" .. lactssl.encoding.url_path_escape(tostring(domain_id)) .. "/dns", nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "webglobe list records failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list records")
  if not data then return nil, decodeErr end
  local list = data
  if type(data.data) == "table" then list = data.data end
  if type(list) ~= "table" then return {} end
  if type(list.records) == "table" then list = list.records end
  if type(list) ~= "table" then return {} end
  return list
end

local function matches(record, name, value)
  return type(record) == "table"
    and string.upper(tostring(record.type or "")) == "TXT"
    and lower(record.name or "") == name
    and tostring(record.data or "") == value
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone, zoneErr = find_zone(ctx, fqdn)
  if not zone then return nil, zoneErr end
  local subdomain = subdomain_of(fqdn, zone.domain)

  local records = list_records(ctx, zone.id)
  if records then
    for _, record in ipairs(records) do
      if matches(record, subdomain, challenge.value) then return true end
    end
  end

  local response, err = call(ctx, "POST",
    "/" .. lactssl.encoding.url_path_escape(tostring(zone.id)) .. "/dns", {
      name = subdomain,
      type = "TXT",
      data = challenge.value,
      ttl = TTL,
    })
  if err then return nil, err end
  if not response.ok then
    return nil, "webglobe create record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone, zoneErr = find_zone(ctx, fqdn)
  if not zone then
    lactssl.log.debug("webglobe: zone not found for " .. fqdn .. ": " .. tostring(zoneErr))
    return true
  end
  local subdomain = subdomain_of(fqdn, zone.domain)

  local records, listErr = list_records(ctx, zone.id)
  if not records then
    -- Webglobe 的公开 API 未提供记录列表端点的稳定文档；无法定位记录时
    -- 不阻断证书收尾，记录需要用户在控制台清理。
    lactssl.log.warn("webglobe: cannot list records for cleanup: " .. tostring(listErr))
    return true
  end

  for _, record in ipairs(records) do
    if matches(record, subdomain, challenge.value) and record.id ~= nil then
      local response, err = call(ctx, "DELETE",
        "/" .. lactssl.encoding.url_path_escape(tostring(zone.id))
          .. "/dns/" .. lactssl.encoding.url_path_escape(tostring(record.id)), nil)
      if err then return nil, err end
      if response.status ~= 404 and not response.ok then
        return nil, "webglobe delete record failed: " .. describe(response)
      end
    end
  end
  return true
end

return plugin
