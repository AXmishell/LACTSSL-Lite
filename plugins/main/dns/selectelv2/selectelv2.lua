-- lactssl-plugin-files: {"i18n.json":"bb1902f0b596a82bc2f73a8fe4fd736e81117242e2b8d2def80b3cf566a45f59","plugin.json":"88a3ecf57d8d0ed7dc64e49191408d3f02ca47a029d790820db663d3069ae79b"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "selectelv2",
  name = "Selectel v2",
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
            key = "selectelv2_base_url",
            label = "",
            label_key = "meta.field.base_url.label",
            type = "text",
          },
          {
            key = "selectelv2_auth_region",
            label = "Auth Region",
            type = "text",
          },
          {
            key = "selectelv2_auth_url",
            label = "Auth URL",
            type = "text",
          },
          {
            key = "selectelv2_username",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "selectelv2_password",
            label = "",
            label_key = "meta.field.password.label",
            secret = true,
            type = "password",
          },
          {
            key = "selectelv2_account_id",
            label = "Account ID",
            type = "text",
          },
          {
            key = "selectelv2_project_id",
            label = "Project ID",
            type = "text",
          },
          {
            key = "selectelv2_user_domain_name",
            label = "User Domain Name",
            type = "text",
          },
        },
        id = "selectelv2",
        name = "Selectel v2",
      },
    },
  },
}

local DEFAULT_BASE = "https://api.selectel.ru/domains/v2"
local DEFAULT_AUTH_URL = "https://cloud.api.selcloud.ru/identity/v3/"
local TTL = 60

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
    return nil, "selectelv2 " .. action .. " returned invalid JSON"
  end
  return data
end

local function config_of(ctx)
  local cfg = (ctx and ctx.config) or {}
  local base = trim(lactssl.cfg.string(cfg, "selectelv2_base_url", ""))
  if base == "" then base = DEFAULT_BASE end
  base = (string.gsub(base, "/+$", ""))

  local authURL = trim(lactssl.cfg.string(cfg, "selectelv2_auth_url", ""))
  if authURL == "" then authURL = DEFAULT_AUTH_URL end
  authURL = (string.gsub(authURL, "/+$", ""))

  return {
    base = base,
    auth_url = authURL,
    username = trim(lactssl.cfg.string(cfg, "selectelv2_username", "")),
    password = trim(lactssl.cfg.string(cfg, "selectelv2_password", "")),
    account_id = trim(lactssl.cfg.string(cfg, "selectelv2_account_id", "")),
    project_id = trim(lactssl.cfg.string(cfg, "selectelv2_project_id", "")),
    user_domain_name = trim(lactssl.cfg.string(cfg, "selectelv2_user_domain_name", "")),
  }
end

local function validate(config)
  if config.username == "" then return nil, "selectelv2 missing username" end
  if config.password == "" then return nil, "selectelv2 missing password" end
  if config.account_id == "" then return nil, "selectelv2 missing account ID" end
  if config.project_id == "" then return nil, "selectelv2 missing project ID" end
  return true
end

local function authorize(config)
  local domain_name = config.user_domain_name
  if domain_name == "" then domain_name = config.account_id end

  local response, err = lactssl.http.request({
    method = "POST",
    url = config.auth_url .. "/auth/tokens",
    headers = { ["Accept"] = "application/json" },
    json = {
      auth = {
        identity = {
          methods = { "password" },
          password = {
            user = {
              name = config.username,
              password = config.password,
              domain = { name = domain_name },
            },
          },
        },
        scope = {
          project = { id = config.project_id },
        },
      },
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "selectelv2 authorize failed: " .. describe(response)
  end

  local token = response.headers and response.headers["x-subject-token"] or nil
  if token == nil or trim(token) == "" then
    return nil, "selectelv2 authorize returned no X-Subject-Token"
  end
  return trim(token)
end

local function call(config, token, method, path, query, payload)
  local options = {
    method = method,
    url = config.base .. path,
    headers = {
      ["Accept"] = "application/json",
      ["X-Auth-Token"] = token,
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

local function find_zone(config, token, fqdn)
  for _, candidate in ipairs(candidates(fqdn)) do
    local response, err = call(config, token, "GET", "/zones", { filter = candidate }, nil)
    if err then return nil, err end
    if not response.ok then
      return nil, "selectelv2 list zones failed: " .. describe(response)
    end
    local data, decodeErr = decode(response, "list zones")
    if not data then return nil, decodeErr end
    local items = data.result
    if type(items) == "table" then
      for _, zone in ipairs(items) do
        if type(zone) == "table" and lower(zone.name or "") == candidate
          and zone.id ~= nil and tostring(zone.id) ~= "" then
          return zone
        end
      end
    end
  end
  return nil, "selectelv2 zone not found for " .. lower(fqdn)
end

local function find_rrset(config, token, zoneID, fqdn)
  local response, err = call(config, token, "GET",
    "/zones/" .. lactssl.encoding.url_path_escape(tostring(zoneID)) .. "/rrset",
    { name = lower(fqdn), rrset_types = "TXT" }, nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "selectelv2 list rrsets failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list rrsets")
  if not data then return nil, decodeErr end
  local items = data.result
  if type(items) == "table" then
    for _, rrset in ipairs(items) do
      if type(rrset) == "table" and lower(rrset.name or "") == lower(fqdn)
        and string.upper(tostring(rrset.type or "TXT")) == "TXT" then
        return rrset
      end
    end
  end
  return nil
end

local function unquote(value)
  return (string.gsub(trim(value), '^"(.*)"$', "%1"))
end

local function records_copy(rrset)
  local out = {}
  if type(rrset.records) == "table" then
    for _, item in ipairs(rrset.records) do
      if type(item) == "table" then
        out[#out + 1] = { content = tostring(item.content or ""), disabled = item.disabled or false }
      end
    end
  end
  return out
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)

  local token, authErr = authorize(config)
  if not token then return nil, authErr end

  local zone, zoneErr = find_zone(config, token, fqdn)
  if not zone then return nil, zoneErr end

  local zoneID = tostring(zone.id)
  local rrset, rrErr = find_rrset(config, token, zoneID, fqdn)
  if rrErr then return nil, rrErr end

  local quoted = '"' .. challenge.value .. '"'
  if rrset then
    local records = records_copy(rrset)
    for _, item in ipairs(records) do
      if unquote(item.content) == challenge.value then return true end
    end
    records[#records + 1] = { content = quoted, disabled = false }

    local response, err = call(config, token, "PATCH",
      "/zones/" .. lactssl.encoding.url_path_escape(zoneID)
        .. "/rrset/" .. lactssl.encoding.url_path_escape(tostring(rrset.id)),
      nil, {
        ttl = tonumber(rrset.ttl) or TTL,
        records = records,
        comment = rrset.comment,
        managed_by = rrset.managed_by,
      })
    if err then return nil, err end
    if not response.ok then
      return nil, "selectelv2 update rrset failed: " .. describe(response)
    end
    return true
  end

  local response, err = call(config, token, "POST",
    "/zones/" .. lactssl.encoding.url_path_escape(zoneID) .. "/rrset",
    nil, {
      name = fqdn .. ".",
      ttl = TTL,
      type = "TXT",
      records = { { content = quoted, disabled = false } },
    })
  if err then return nil, err end
  if not response.ok then
    return nil, "selectelv2 create rrset failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)

  local token, authErr = authorize(config)
  if not token then return nil, authErr end

  local zone, zoneErr = find_zone(config, token, fqdn)
  if not zone then return nil, zoneErr end

  local zoneID = tostring(zone.id)
  local rrset, rrErr = find_rrset(config, token, zoneID, fqdn)
  if rrErr then return nil, rrErr end
  if not rrset then
    lactssl.log.debug("selectelv2: rrset already absent for " .. fqdn)
    return true
  end

  local records = records_copy(rrset)
  local matched = nil
  for index, item in ipairs(records) do
    if unquote(item.content) == challenge.value then
      matched = index
      break
    end
  end
  if not matched then
    lactssl.log.debug("selectelv2: no matching TXT record for " .. fqdn)
    return true
  end

  local rrsetID = tostring(rrset.id)
  if #records == 1 then
    local response, err = call(config, token, "DELETE",
      "/zones/" .. lactssl.encoding.url_path_escape(zoneID)
        .. "/rrset/" .. lactssl.encoding.url_path_escape(rrsetID), nil, nil)
    if err then return nil, err end
    if response.status ~= 404 and not response.ok then
      return nil, "selectelv2 delete rrset failed: " .. describe(response)
    end
    return true
  end

  table.remove(records, matched)
  local response, err = call(config, token, "PATCH",
    "/zones/" .. lactssl.encoding.url_path_escape(zoneID)
      .. "/rrset/" .. lactssl.encoding.url_path_escape(rrsetID),
    nil, {
      ttl = tonumber(rrset.ttl) or TTL,
      records = records,
      comment = rrset.comment,
      managed_by = rrset.managed_by,
    })
  if err then return nil, err end
  if response.status ~= 404 and not response.ok then
    return nil, "selectelv2 update rrset failed: " .. describe(response)
  end
  return true
end

return plugin
