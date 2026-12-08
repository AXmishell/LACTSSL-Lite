-- lactssl-plugin-files: {"i18n.json":"cca9eeefd358361178f24a94dc2285de99f531b71d8a9d6cb5d508f8fa01169f","plugin.json":"14cee312e6ab4c1b72e1517d39d1ab163f468b5233d39ac80a9e65ebec3b6d8b"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "curanet",
  name = "Curanet",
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
            key = "curanet_client_id",
            label = "Client ID",
            required = true,
            type = "text",
          },
          {
            key = "curanet_client_secret",
            label = "Client secret",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "curanet",
        name = "Curanet",
      },
    },
  },
}

local BASE_URL = "https://api.curanet.dk"
local AUTH_URL = "https://apiauth.dk.team.blue/realms/curanet/protocol/openid-connect/token"
local TTL = 120

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return string.gsub(trim(value), "%.$", "")
end

local function fail(prefix, response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  return nil, prefix .. ": HTTP " .. tostring(response and response.status or 0) .. " " .. body
end

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function get_token(config)
  local api_key = lactssl.cfg.string(config, "curanet_api_key", "")
  if api_key ~= "" then return api_key end

  local client_id = lactssl.cfg.string(config, "curanet_client_id", "")
  local client_secret = lactssl.cfg.string(config, "curanet_client_secret", "")
  if client_id == "" or client_secret == "" then
    return nil, "curanet client_id and client_secret are required"
  end

  local response, err = lactssl.http.request({
    method = "POST",
    url = AUTH_URL,
    headers = { ["Accept"] = "application/json" },
    form = {
      grant_type = "client_credentials",
      client_id = client_id,
      client_secret = client_secret,
      scope = "dns",
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("curanet token request failed", response) end

  local data, decodeErr = lactssl.json.decode(response.body)
  if decodeErr or type(data) ~= "table" or type(data.access_token) ~= "string" or data.access_token == "" then
    return nil, "curanet token response did not contain access_token"
  end
  return data.access_token
end

local function list_records(token, zone, name)
  return lactssl.http.request({
    method = "GET",
    url = BASE_URL .. "/dns/v2/Domains/" .. lactssl.encoding.url_path_escape(zone) .. "/Records",
    headers = { ["Authorization"] = "Bearer " .. token, ["Accept"] = "application/json" },
    query = { name = name, type = "TXT" },
    timeout_ms = 30000,
  })
end

local function find_zone(token, fqdn)
  local labels = labels_of(fqdn)
  local lastErr
  for index = 1, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    local response, err = list_records(token, candidate, fqdn)
    if err then
      lastErr = err
    elseif response.ok then
      return candidate
    elseif response.status == 401 or response.status == 403 then
      return nil, fail("curanet zone lookup failed", response)
    end
  end
  if lastErr then return nil, lastErr end
  return nil, "could not find curanet zone for " .. fqdn
end

local function update(ctx, cleanup)
  local token, tokenErr = get_token(ctx.config or {})
  if tokenErr then return nil, tokenErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(token, fqdn)
  if zoneErr then return nil, zoneErr end

  if not cleanup then
    local response, err = lactssl.http.request({
      method = "POST",
      url = BASE_URL .. "/dns/v2/Domains/" .. lactssl.encoding.url_path_escape(zone) .. "/Records",
      headers = {
        ["Authorization"] = "Bearer " .. token,
        ["Accept"] = "application/json",
        ["Content-Type"] = "application/json",
      },
      json = { name = fqdn, type = "TXT", ttl = TTL, data = challenge.value },
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if not response.ok then return fail("curanet create record failed", response) end
    return true
  end

  local response, err = list_records(token, zone, fqdn)
  if err then return nil, err end
  if not response.ok then return fail("curanet list records failed", response) end

  local records, decodeErr = lactssl.json.decode(response.body)
  if decodeErr then return nil, "curanet records response is invalid: " .. tostring(decodeErr) end
  if type(records) == "table" then
    for _, record in ipairs(records) do
      if record.type == "TXT" and strip_dot(record.name) == fqdn
        and (record.data == challenge.value or record.data == '"' .. challenge.value .. '"') then
        local deleteResponse, deleteErr = lactssl.http.request({
          method = "DELETE",
          url = BASE_URL .. "/dns/v2/Domains/" .. lactssl.encoding.url_path_escape(zone)
            .. "/Records/" .. tostring(record.id),
          headers = { ["Authorization"] = "Bearer " .. token, ["Accept"] = "application/json" },
          timeout_ms = 30000,
        })
        if deleteErr then return nil, deleteErr end
        if not deleteResponse.ok then return fail("curanet delete record failed", deleteResponse) end
        return true
      end
    end
  end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return update(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return update(ctx, true) end

return plugin
