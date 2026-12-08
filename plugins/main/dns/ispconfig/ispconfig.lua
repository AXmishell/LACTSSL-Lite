-- lactssl-plugin-files: {"i18n.json":"1c2d715064fc7d11ad640a63e8cac542dcbfb27ba8974058f4725cc453d608ee","plugin.json":"a9940d24238117b41caf4d79cdf590ff7b9a78366139ff35b94028dcbe0a2fb2"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "ispconfig",
  name = "ISPConfig 3",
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
            key = "ispconfig_server_url",
            label = "Server URL",
            type = "text",
          },
          {
            key = "ispconfig_username",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "ispconfig_password",
            label = "",
            label_key = "meta.field.password.label",
            type = "password",
          },
          {
            key = "ispconfig_insecure_skip_verify",
            label = "Insecure Skip Verify",
            type = "text",
          },
        },
        id = "ispconfig",
        name = "ISPConfig 3",
      },
    },
  },
}

local TTL = 120

local function trim_dot(value)
  return (string.gsub(lactssl.util.trim(value or ""), "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function candidates(fqdn)
  local labels = {}
  for label in string.gmatch(trim_dot(fqdn), "[^.]+") do labels[#labels + 1] = label end
  local names = {}
  for i = 1, #labels do
    names[#names + 1] = table.concat(labels, ".", i, #labels)
  end
  return names
end

local function truthy(value)
  local text = lower(lactssl.util.trim(value or ""))
  return text == "true" or text == "1" or text == "yes" or text == "on"
end

local function config(ctx)
  local cfg = ctx.config or {}
  local serverURL = lactssl.util.trim(lactssl.cfg.string(cfg, "ispconfig_server_url", ""))
  local username = lactssl.cfg.string(cfg, "ispconfig_username", "")
  local password = lactssl.cfg.string(cfg, "ispconfig_password", "")
  if serverURL == "" then return nil, "ispconfig server URL is required" end
  if username == "" or password == "" then
    return nil, "ispconfig username and password are required"
  end
  return {
    serverURL = serverURL,
    username = username,
    password = password,
    skipVerify = truthy(lactssl.cfg.string(cfg, "ispconfig_insecure_skip_verify", "")),
  }
end

local function endpoint(cfg, action)
  local base = string.gsub(cfg.serverURL, "%?.*$", "")
  base = string.gsub(base, "/+$", "")
  return base .. "?" .. action
end

local function call(ctx, cfg, action, payload)
  local response, err = lactssl.http.request({
    method = "POST",
    url = endpoint(cfg, action),
    headers = { ["Accept"] = "application/json" },
    json = payload,
    skip_verify = cfg.skipVerify,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local data = nil
  if lactssl.util.trim(response.body or "") ~= "" then
    local decoded = lactssl.json.decode(response.body)
    if type(decoded) == "table" then data = decoded end
  end
  if not response.ok then
    return nil, "ispconfig API HTTP " .. tostring(response.status) .. ": "
      .. lactssl.util.truncate_utf8(response.body or "", 300)
  end
  if not data then return nil, "ispconfig API returned an empty response" end
  return data
end

local function login(ctx, cfg)
  local data, err = call(ctx, cfg, "login", {
    username = cfg.username,
    password = cfg.password,
    client_login = false,
  })
  if not data then return nil, err end
  if data.code ~= "ok" then
    return nil, "ispconfig login failed: " .. tostring(data.message or data.code)
  end
  if data.response == nil then return nil, "ispconfig login did not return a session id" end
  return tostring(data.response)
end

local function find_zone(ctx, cfg, session, fqdn)
  for _, candidate in ipairs(candidates(fqdn)) do
    local data = call(ctx, cfg, "dns_zone_get_id", {
      session_id = session,
      origin = candidate,
    })
    if data and data.code == "ok" and data.response ~= nil then
      local zoneID = tonumber(data.response)
      if zoneID and zoneID > 0 then
        return { id = tostring(zoneID), origin = candidate }
      end
    end
  end
  return nil, "ispconfig zone not found for " .. trim_dot(fqdn)
end

local function get_zone(ctx, cfg, session, zoneID)
  local data, err = call(ctx, cfg, "dns_zone_get", {
    session_id = session,
    primary_id = zoneID,
  })
  if not data then return nil, err end
  if data.code ~= "ok" then
    return nil, "ispconfig dns_zone_get failed: " .. tostring(data.message or data.code)
  end
  local zone = data.response
  if type(zone) == "table" and zone[1] ~= nil then zone = zone[1] end
  if type(zone) ~= "table" then return nil, "ispconfig dns_zone_get returned no zone" end
  return zone
end

local function client_id(ctx, cfg, session, sysUserID)
  local data, err = call(ctx, cfg, "client_get_id", {
    session_id = session,
    sys_userid = tostring(sysUserID or ""),
  })
  if not data then return nil, err end
  if data.code ~= "ok" then
    return nil, "ispconfig client_get_id failed: " .. tostring(data.message or data.code)
  end
  local id = tonumber(data.response)
  if not id then return nil, "ispconfig client_get_id returned no client id" end
  return id
end

local function delete_record(ctx, cfg, session, recordID)
  local data, err = call(ctx, cfg, "dns_txt_delete", {
    session_id = session,
    primary_id = tostring(recordID),
    update_serial = true,
  })
  if not data then return nil, err end
  if data.code ~= "ok" then
    local message = tostring(data.message or data.code)
    if string.find(lower(message), "not found", 1, true)
      or string.find(lower(message), "not exist", 1, true) then
      return true
    end
    return nil, "ispconfig dns_txt_delete failed: " .. message
  end
  return true
end

local function present(ctx)
  local cfg, cfgErr = config(ctx)
  if not cfg then return nil, cfgErr end
  local challenge = lactssl.record.get(ctx)
  local session, loginErr = login(ctx, cfg)
  if not session then return nil, loginErr end
  local zone, zoneErr = find_zone(ctx, cfg, session, challenge.fqdn)
  if not zone then return nil, zoneErr end
  local zoneInfo, infoErr = get_zone(ctx, cfg, session, zone.id)
  if not zoneInfo then return nil, infoErr end
  local clientID, clientErr = client_id(ctx, cfg, session, zoneInfo.sys_userid)
  if not clientID then return nil, clientErr end

  local data, err = call(ctx, cfg, "dns_txt_add", {
    session_id = session,
    client_id = tostring(clientID),
    params = {
      server_id = "serverA",
      zone = tostring(zoneInfo.id or zone.id),
      name = challenge.fqdn,
      type = "txt",
      data = challenge.value,
      aux = "0",
      ttl = tostring(TTL),
      active = "y",
      stamp = lactssl.time.format_utc(lactssl.time.now(), "2006-01-02 15:04:05"),
    },
    update_serial = true,
  })
  if not data then return nil, err end
  if data.code ~= "ok" then
    return nil, "ispconfig dns_txt_add failed: " .. tostring(data.message or data.code)
  end
  return true
end

local function cleanup(ctx)
  local cfg, cfgErr = config(ctx)
  if not cfg then return nil, cfgErr end
  local challenge = lactssl.record.get(ctx)
  local session, loginErr = login(ctx, cfg)
  if not session then return nil, loginErr end

  local data, err = call(ctx, cfg, "dns_txt_get", {
    session_id = session,
    primary_id = {
      name = challenge.fqdn,
      type = "txt",
    },
  })
  if not data then return nil, err end
  if data.code ~= "ok" then
    local message = lower(tostring(data.message or data.code))
    if string.find(message, "not found", 1, true)
      or string.find(message, "not exist", 1, true) then
      return true
    end
    return nil, "ispconfig dns_txt_get failed: " .. tostring(data.message or data.code)
  end

  local record = data.response
  if type(record) == "table" and record[1] ~= nil then record = record[1] end
  if type(record) ~= "table" or record.id == nil then return true end
  if record.data ~= nil and tostring(record.data) ~= challenge.value then
    lactssl.log.debug("ispconfig: TXT record content does not match, leaving it in place")
    return true
  end
  return delete_record(ctx, cfg, session, record.id)
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return present(ctx) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return cleanup(ctx) end

return plugin
