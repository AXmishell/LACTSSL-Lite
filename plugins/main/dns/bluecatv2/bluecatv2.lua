-- lactssl-plugin-files: {"i18n.json":"92320c91dbe61169bb6e9ac66e1dc9fcd46e3e391507a030bebb1735d694d1c9","plugin.json":"16ea9cd3387dcf193b36820c9025229f3b31a6b0b709d661380c4362e8e15b02"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "bluecatv2",
  name = "Bluecat v2",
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
            key = "bluecatv2_skip_deploy",
            label = "Skip Deploy",
            type = "text",
          },
          {
            key = "bluecatv2_server_url",
            label = "Server URL",
            type = "text",
          },
          {
            key = "bluecatv2_username",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "bluecatv2_password",
            label = "",
            label_key = "meta.field.password.label",
            secret = true,
            type = "password",
          },
          {
            key = "bluecatv2_config_name",
            label = "Config Name",
            type = "text",
          },
          {
            key = "bluecatv2_view_name",
            label = "View Name",
            type = "text",
          },
        },
        id = "bluecatv2",
        name = "Bluecat v2",
      },
    },
  },
}

local ttl = 120

local function unfqdn(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(text, 300)
end

local function labels_of(name)
  local labels = {}
  for label in string.gmatch(name, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function base_url(ctx)
  local value = lactssl.cfg.string(ctx.config or {}, "bluecatv2_server_url", "")
  return (string.gsub(value, "/+$", ""))
end

local function skip_deploy(ctx)
  local value = lactssl.cfg.string(ctx.config or {}, "bluecatv2_skip_deploy", "false")
  return lower(value) == "true" or value == "1"
end

local function check_credentials(ctx)
  local config = ctx.config or {}
  local required = {
    "bluecatv2_server_url", "bluecatv2_username", "bluecatv2_password",
    "bluecatv2_config_name", "bluecatv2_view_name",
  }
  for _, key in ipairs(required) do
    if lactssl.cfg.string(config, key, "") == "" then
      return nil, "bluecatv2 credentials missing: " .. key
    end
  end
  return true
end

local function api_request(ctx, method, path, query, payload, token)
  local options = {
    method = method,
    url = base_url(ctx) .. "/api/v2" .. path,
    headers = { ["Accept"] = "application/json" },
    timeout_ms = 30000,
  }
  if query ~= nil then options.query = query end
  if token ~= nil and token ~= "" then
    options.headers["Authorization"] = "Basic " .. token
  end
  if payload ~= nil then
    options.headers["Content-Type"] = "application/json"
    options.json = payload
  end
  return lactssl.http.request(options)
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "bluecatv2 " .. action .. " returned invalid JSON"
  end
  return data
end

local function create_session(ctx)
  local config = ctx.config or {}
  local response, err = api_request(ctx, "POST", "/sessions", nil, {
    username = lactssl.cfg.string(config, "bluecatv2_username", ""),
    password = lactssl.cfg.string(config, "bluecatv2_password", ""),
  }, nil)
  if err then return nil, err end
  local data, decodeErr = decode(response, "create session")
  if decodeErr then return nil, decodeErr end
  if not response.ok then
    return nil, "bluecatv2 create session failed: " .. describe(response)
  end
  local token = data.basicAuthenticationCredentials
  if token == nil or token == "" then
    token = lactssl.encoding.base64_encode(
      lactssl.cfg.string(config, "bluecatv2_username", "") .. ":"
        .. lactssl.cfg.string(config, "bluecatv2_password", ""))
  end
  return token
end

local function zone_filter(ctx, name)
  local config = ctx.config or {}
  return "absoluteName:eq('" .. name .. "') and configuration.name:eq('"
    .. lactssl.cfg.string(config, "bluecatv2_config_name", "") .. "') and view.name:eq('"
    .. lactssl.cfg.string(config, "bluecatv2_view_name", "") .. "')"
end

local function find_zone(ctx, token, fqdn)
  local labels = labels_of(lower(unfqdn(fqdn)))
  for index = 1, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    local response, err = api_request(ctx, "GET", "/zones", {
      fields = "id,absoluteName,configuration.id,configuration.name,view.id,view.name",
      filter = zone_filter(ctx, candidate),
    }, nil, token)
    if err then return nil, err end
    if response.ok then
      local data, decodeErr = decode(response, "list zones")
      if decodeErr then return nil, decodeErr end
      local zones = data.data
      if type(zones) == "table" then
        for _, zone in ipairs(zones) do
          if lower(unfqdn(tostring(zone.absoluteName or ""))) == candidate then
            return zone
          end
        end
      end
    end
  end
  return nil, "bluecatv2 no zone found for fqdn: " .. fqdn
end

local function subdomain(fqdn, zone)
  local name = lower(unfqdn(fqdn))
  local target = lower(unfqdn(zone))
  if name == target then
    return nil, "no subdomain because the domain and the zone are identical: " .. name
  end
  local suffix = "." .. target
  if string.sub(name, -#suffix) ~= suffix then
    return nil, name .. " is not a subdomain of " .. target
  end
  return string.sub(name, 1, #name - #suffix)
end

local function deploy_zone(ctx, token, zone_id)
  if skip_deploy(ctx) then return true end
  local response, err = api_request(ctx, "POST",
    "/zones/" .. lactssl.encoding.url_path_escape(tostring(zone_id)) .. "/deployments",
    nil, { type = "QuickDeployment" }, token)
  if err then return nil, err end
  if not response.ok then
    return nil, "bluecatv2 deploy zone failed: " .. describe(response)
  end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local token, sessionErr = create_session(ctx)
  if not token then return nil, sessionErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))

  local zone, zoneErr = find_zone(ctx, token, fqdn)
  if not zone then return nil, zoneErr end
  local zone_id = zone.id
  if zone_id == nil then return nil, "bluecatv2 zone is missing id" end

  local name, subErr = subdomain(fqdn, tostring(zone.absoluteName or ""))
  if not name then return nil, "bluecatv2: " .. subErr end

  local response, err = api_request(ctx, "POST",
    "/zones/" .. lactssl.encoding.url_path_escape(tostring(zone_id)) .. "/resourceRecords",
    nil, {
      type = "TXTRecord",
      name = name,
      text = challenge.value,
      ttl = ttl,
      recordType = "TXT",
    }, token)
  if err then return nil, err end
  if not response.ok then
    return nil, "bluecatv2 create resource record failed: " .. describe(response)
  end

  local deployOk, deployErr = deploy_zone(ctx, token, zone_id)
  if not deployOk then return nil, deployErr end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local token, sessionErr = create_session(ctx)
  if not token then return nil, sessionErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))

  local zone, zoneErr = find_zone(ctx, token, fqdn)
  if not zone then
    local text = lower(tostring(zoneErr))
    if string.find(text, "no zone found", 1, true) then return true end
    return nil, zoneErr
  end
  local zone_id = zone.id
  if zone_id == nil then return nil, "bluecatv2 zone is missing id" end

  local listResponse, err = api_request(ctx, "GET",
    "/zones/" .. lactssl.encoding.url_path_escape(tostring(zone_id)) .. "/resourceRecords",
    {
      fields = "id,absoluteName,name,text,recordType",
      filter = "absoluteName:eq('" .. fqdn .. "')",
    }, nil, token)
  if err then return nil, err end
  if listResponse.status == 404 then return true end
  if not listResponse.ok then
    return nil, "bluecatv2 list resource records failed: " .. describe(listResponse)
  end

  local data, decodeErr = decode(listResponse, "list resource records")
  if decodeErr then return nil, decodeErr end
  local records = data.data
  if type(records) ~= "table" then return true end

  local removed = false
  for _, record in ipairs(records) do
    local text = tostring(record.text or "")
    local record_type = lower(tostring(record.recordType or record.type or ""))
    if record.id ~= nil and (record_type == "txt" or record_type == "txtrecord")
      and (text == challenge.value or text == '"' .. challenge.value .. '"') then
      local deleteResponse, deleteErr = api_request(ctx, "DELETE",
        "/resourceRecords/" .. lactssl.encoding.url_path_escape(tostring(record.id)),
        nil, nil, token)
      if deleteErr then return nil, deleteErr end
      if deleteResponse.status ~= 404 and not deleteResponse.ok then
        return nil, "bluecatv2 delete resource record failed: " .. describe(deleteResponse)
      end
      removed = true
    end
  end

  if removed then
    local deployOk, deployErr = deploy_zone(ctx, token, zone_id)
    if not deployOk then return nil, deployErr end
  end
  return true
end

return plugin
