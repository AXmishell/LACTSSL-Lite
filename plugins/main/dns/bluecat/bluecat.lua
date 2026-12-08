-- lactssl-plugin-files: {"i18n.json":"039546a8be1da8e3f3ffd302cffde20c692285ab10035ac938cfca5190a82e8f","plugin.json":"8f9e7079cc927c0655aa3bf6af4d356f5391a8819a77a5caa04cc42ed3d11397"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "bluecat",
  name = "Bluecat",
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
            key = "bluecat_skip_deploy",
            label = "Skip Deploy",
            type = "text",
          },
          {
            key = "bluecat_server_url",
            label = "Server URL",
            type = "text",
          },
          {
            key = "bluecat_user_name",
            label = "User Name",
            type = "text",
          },
          {
            key = "bluecat_password",
            label = "",
            label_key = "meta.field.password.label",
            secret = true,
            type = "password",
          },
          {
            key = "bluecat_config_name",
            label = "Config Name",
            type = "text",
          },
          {
            key = "bluecat_dns_view",
            label = "DNS View",
            type = "text",
          },
        },
        id = "bluecat",
        name = "Bluecat",
      },
    },
  },
}

local ttl = 120
local txt_type = "TXTRecord"
local config_type = "Configuration"
local view_type = "View"
local zone_type = "Zone"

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
  local value = lactssl.cfg.string(ctx.config or {}, "bluecat_server_url", "")
  return (string.gsub(value, "/+$", ""))
end

local function skip_deploy(ctx)
  local value = lactssl.cfg.string(ctx.config or {}, "bluecat_skip_deploy", "false")
  return lower(value) == "true" or value == "1"
end

local function check_credentials(ctx)
  local config = ctx.config or {}
  local required = {
    "bluecat_server_url", "bluecat_user_name", "bluecat_password",
    "bluecat_config_name", "bluecat_dns_view",
  }
  for _, key in ipairs(required) do
    if lactssl.cfg.string(config, key, "") == "" then
      return nil, "bluecat credentials missing: " .. key
    end
  end
  return true
end

local function endpoint(ctx, resource)
  return base_url(ctx) .. "/Services/REST/v1/" .. resource
end

local function api_request(ctx, method, resource, query, payload, token)
  local options = {
    method = method,
    url = endpoint(ctx, resource),
    headers = { ["Accept"] = "application/json" },
    timeout_ms = 30000,
  }
  if query ~= nil then options.query = query end
  if token ~= nil and token ~= "" then
    options.headers["Authorization"] = token
  end
  if payload ~= nil then
    options.headers["Content-Type"] = "application/json"
    options.json = payload
  end
  return lactssl.http.request(options)
end

local function login(ctx)
  local config = ctx.config or {}
  local response, err = api_request(ctx, "GET", "login", {
    username = lactssl.cfg.string(config, "bluecat_user_name", ""),
    password = lactssl.cfg.string(config, "bluecat_password", ""),
  }, nil, nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "bluecat login failed: " .. describe(response)
  end
  local body = response.body or ""
  if string.find(body, "Authentication Error", 1, true) then
    return nil, "bluecat login failed: authentication error"
  end
  local token = string.match(body, "BAMAuthToken: [^ ]+")
  if not token or token == "" then
    return nil, "bluecat login response is missing BAMAuthToken"
  end
  return token
end

local function logout(ctx, token)
  if not token or token == "" then return end
  local response, err = api_request(ctx, "GET", "logout", nil, nil, token)
  if err then return end
  if response.ok then
    local body = response.body or ""
    if not string.find(body, "successfully", 1, true) then
      lactssl.log.debug("bluecat logout did not confirm session deletion")
    end
  end
end

local function decode_entity(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return nil end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "bluecat " .. action .. " returned invalid JSON"
  end
  return data
end

local function get_entity(ctx, token, parent_id, name, object_type)
  local response, err = api_request(ctx, "GET", "getEntityByName", {
    parentId = tostring(parent_id),
    name = name,
    type = object_type,
  }, nil, token)
  if err then return nil, err end
  if response.status == 404 then return nil end
  if not response.ok then
    local text = lower(response.body or "")
    if string.find(text, "not found", 1, true) then return nil end
    return nil, "bluecat get " .. object_type .. " failed: " .. describe(response)
  end
  local entity, decodeErr = decode_entity(response, "get entity")
  if decodeErr then return nil, decodeErr end
  if type(entity) ~= "table" then return nil end
  if entity.id == nil or tonumber(entity.id or 0) == 0 then return nil end
  return entity
end

local function lookup_view_id(ctx, token)
  local config = ctx.config or {}
  local configuration, err = get_entity(ctx, token, 0,
    lactssl.cfg.string(config, "bluecat_config_name", ""), config_type)
  if err then return nil, err end
  if not configuration then
    return nil, "bluecat configuration not found: "
      .. lactssl.cfg.string(config, "bluecat_config_name", "")
  end

  local view, viewErr = get_entity(ctx, token, configuration.id,
    lactssl.cfg.string(config, "bluecat_dns_view", ""), view_type)
  if viewErr then return nil, viewErr end
  if not view then
    return nil, "bluecat DNS view not found: "
      .. lactssl.cfg.string(config, "bluecat_dns_view", "")
  end
  return view.id
end

local function lookup_parent_zone(ctx, token, view_id, fqdn)
  local labels = labels_of(lower(unfqdn(fqdn)))
  if #labels == 0 then return view_id, "" end

  local name = labels[1]
  local parent = view_id
  for index = #labels, 1, -1 do
    local zone, err = get_entity(ctx, token, parent, labels[index], zone_type)
    if err then return nil, nil, err end
    if not zone then break end
    if index > 1 then
      name = table.concat(labels, ".", 1, index - 1)
    end
    parent = zone.id
  end
  return parent, name
end

local function deploy(ctx, token, parent_id)
  if skip_deploy(ctx) then return true end
  local response, err = api_request(ctx, "POST", "quickDeploy", {
    entityId = tostring(parent_id),
  }, nil, token)
  if err then return nil, err end
  if response.status ~= 200 and response.status ~= 201 then
    return nil, "bluecat deploy failed: " .. describe(response)
  end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local token, loginErr = login(ctx)
  if not token then return nil, loginErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)

  local view_id, viewErr = lookup_view_id(ctx, token)
  if not view_id then
    logout(ctx, token)
    return nil, viewErr
  end

  local parent_id, name, zoneErr = lookup_parent_zone(ctx, token, view_id, fqdn)
  if not parent_id then
    logout(ctx, token)
    return nil, zoneErr
  end
  if name == "" then
    logout(ctx, token)
    return nil, "bluecat: could not determine host name for " .. fqdn
  end

  local properties = "ttl=" .. tostring(ttl) .. "|absoluteName=" .. fqdn
    .. "|txt=" .. challenge.value .. "|"
  local response, err = api_request(ctx, "POST", "addEntity", {
    parentId = tostring(parent_id),
  }, {
    name = name,
    type = txt_type,
    properties = properties,
  }, token)
  if err then
    logout(ctx, token)
    return nil, err
  end
  if not response.ok then
    logout(ctx, token)
    return nil, "bluecat add TXT record failed: " .. describe(response)
  end

  local deployOk, deployErr = deploy(ctx, token, parent_id)
  logout(ctx, token)
  if not deployOk then return nil, deployErr end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local token, loginErr = login(ctx)
  if not token then return nil, loginErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)

  local view_id, viewErr = lookup_view_id(ctx, token)
  if not view_id then
    logout(ctx, token)
    return nil, viewErr
  end

  local parent_id, name, zoneErr = lookup_parent_zone(ctx, token, view_id, fqdn)
  if not parent_id then
    logout(ctx, token)
    return nil, zoneErr
  end

  local entity, entityErr = get_entity(ctx, token, parent_id, name, txt_type)
  if entityErr then
    logout(ctx, token)
    return nil, entityErr
  end
  if not entity then
    logout(ctx, token)
    return true
  end

  local response, err = api_request(ctx, "DELETE", "delete", {
    objectId = tostring(entity.id),
  }, nil, token)
  if err then
    logout(ctx, token)
    return nil, err
  end
  if response.status ~= 200 and response.status ~= 204 and response.status ~= 404 then
    logout(ctx, token)
    return nil, "bluecat delete TXT record failed: " .. describe(response)
  end

  local deployOk, deployErr = deploy(ctx, token, parent_id)
  logout(ctx, token)
  if not deployOk then return nil, deployErr end
  return true
end

return plugin
