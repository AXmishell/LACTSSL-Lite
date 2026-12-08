-- lactssl-plugin-files: {"i18n.json":"29713586d1bba92c74354bdd152c5ec368a7d34e43ac4af10bf6b2188d96ec79","plugin.json":"1cc641c294e85a50a3f5983ce3e4611d9564f83a48af73752d95ea72c6af623d"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "clouddns",
  name = "CloudDNS",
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
            key = "clouddns_client_id",
            label = "Client ID",
            required = true,
            type = "text",
          },
          {
            key = "clouddns_email",
            label = "",
            label_key = "meta.field.email.label",
            required = true,
            type = "text",
          },
          {
            key = "clouddns_password",
            label = "",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "clouddns",
        name = "CloudDNS",
      },
    },
  },
}

local LOGIN_URL = "https://admin.vshosting.cloud/api/public/auth/login"
local BASE = "https://admin.vshosting.cloud/clouddns"
local TTL = 300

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

local function login(cfg)
  local email = lactssl.cfg.string(cfg, "clouddns_email", "")
  local password = lactssl.cfg.string(cfg, "clouddns_password", "")
  local clientID = lactssl.cfg.string(cfg, "clouddns_client_id", "")
  if clientID == "" or email == "" or password == "" then
    return nil, "clouddns client id, email and password are required"
  end
  local response, err = lactssl.http.request({
    method = "POST",
    url = LOGIN_URL,
    headers = { ["Accept"] = "application/json" },
    json = { email = email, password = password },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "clouddns login failed: " .. describe(response) end
  local data = decode(response) or {}
  local auth = data.auth or {}
  local token = auth.accessToken
  if type(token) ~= "string" or token == "" then
    return nil, "clouddns login did not return an access token"
  end
  return { token = token, client_id = clientID }
end

local function call(client, method, path, payload)
  local options = {
    method = method,
    url = BASE .. path,
    headers = { ["Authorization"] = "Bearer " .. client.token, ["Accept"] = "application/json" },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  local response, err = lactssl.http.request(options)
  if err then return nil, err end
  return response
end

local function find_zone(client, fqdn)
  for _, candidate in ipairs(suffixes(fqdn)) do
    local response, err = call(client, "POST", "/domain/search", {
      search = lactssl.json.array({
        { name = "clientId", operator = "eq", value = client.client_id },
        { name = "domainName", operator = "eq", value = candidate },
      }),
    })
    if not response then return nil, err end
    if not response.ok then return nil, "clouddns domain search failed: " .. describe(response) end
    local data = decode(response) or {}
    local items = data.items or {}
    if #items > 0 and items[1].id then return items[1] end
  end
  return nil, "clouddns zone not found for " .. strip_dot(fqdn)
end

local function publish(client, domain_id)
  local response, err = call(client, "PUT", "/domain/" .. segment(domain_id) .. "/publish", { soaTtl = TTL })
  if not response then return nil, err end
  if not response.ok then return nil, "clouddns publish failed: " .. describe(response) end
  return true
end

local function resolve(ctx)
  local client, err = login(ctx.config or {})
  if not client then return nil, err end
  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(client, challenge.fqdn)
  if not zone then return nil, zoneErr end
  return { client = client, challenge = challenge, zone = zone }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local response, err = call(state.client, "POST", "/record-txt", {
    domainId = state.zone.id,
    name = state.challenge.fqdn,
    value = state.challenge.value,
    type = "TXT",
  })
  if not response then return nil, err end
  if not response.ok then return nil, "clouddns add record failed: " .. describe(response) end
  return publish(state.client, state.zone.id)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local detail, err = call(state.client, "GET", "/domain/" .. segment(state.zone.id))
  if not detail then return nil, err end
  if not detail.ok then return nil, "clouddns domain detail failed: " .. describe(detail) end
  local data = decode(detail) or {}
  local target = nil
  for _, record in ipairs(data.lastDomainRecordList or {}) do
    if tostring(record.name or "") == state.challenge.fqdn and string.upper(tostring(record.type or "")) == "TXT" then
      target = record
      break
    end
  end
  if not target then return true end
  local response, httpErr = call(state.client, "DELETE", "/record/" .. segment(target.id))
  if not response then return nil, httpErr end
  if not response.ok and response.status ~= 404 then
    return nil, "clouddns delete record failed: " .. describe(response)
  end
  return publish(state.client, state.zone.id)
end

return plugin
