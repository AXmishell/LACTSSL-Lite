-- lactssl-plugin-files: {"i18n.json":"3c4b79aefaa315e1770e93fe1488130051a19fe2a4b9c82aad4e203d0e831797","plugin.json":"aafed68eb2db27baf8c98504040c49b1ac246f2fba7cfc76dd9f60f2f1aa76a3"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "dyn",
  name = "Dyn Managed DNS",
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
            key = "dyn_customer_name",
            label = "Customer Name",
            required = true,
            type = "text",
          },
          {
            key = "dyn_user_name",
            label = "User Name",
            required = true,
            type = "text",
          },
          {
            key = "dyn_password",
            label = "",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "dyn",
        name = "Dyn Managed DNS",
      },
    },
  },
}

local base_url = "https://api.dynect.net/REST"
local ttl = 300

local function unfqdn(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function describe(data, response)
  local messages = data and data.msgs
  if type(messages) == "table" then
    local ok, text = pcall(lactssl.json.encode, messages)
    if ok and text and text ~= "" then return text end
  end
  if messages ~= nil and tostring(messages) ~= "" then return tostring(messages) end
  local body = lactssl.util.trim((response and response.body) or "")
  if body ~= "" then return lactssl.util.truncate_utf8(body, 300) end
  return "HTTP " .. tostring(response and response.status or 0)
end

local function decode(response, action)
  local data, err = lactssl.json.decode(response.body or "")
  if err or type(data) ~= "table" then
    return nil, "dyn " .. action .. " returned invalid JSON"
  end
  return data
end

local function call(method, path, payload, token)
  local headers = { ["Accept"] = "application/json" }
  if payload ~= nil then headers["Content-Type"] = "application/json" end
  if token and token ~= "" then headers["Auth-Token"] = token end
  local options = {
    method = method,
    url = base_url .. path,
    headers = headers,
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  local response, err = lactssl.http.request(options)
  if err then return nil, err end
  return response
end

local function login(ctx)
  local config = ctx.config or {}
  local customer = lactssl.cfg.string(config, "dyn_customer_name", "")
  local user = lactssl.cfg.string(config, "dyn_user_name", "")
  local password = lactssl.cfg.string(config, "dyn_password", "")
  if customer == "" or user == "" or password == "" then
    return nil, "dyn customer name, user name and password are required"
  end

  local response, err = call("POST", "/Session", {
    customer_name = customer,
    user_name = user,
    password = password,
  }, nil)
  if err then return nil, err end

  local data, decodeErr = decode(response, "login")
  if decodeErr then return nil, decodeErr end
  if not response.ok or tostring(data.status or "") == "failure" then
    return nil, "dyn login failed: " .. describe(data, response)
  end
  local token = data.data and data.data.token
  if not token or tostring(token) == "" then
    return nil, "dyn login did not return a token"
  end
  return tostring(token)
end

local function logout(token)
  local response = call("DELETE", "/Session", nil, token)
  if response and response.ok then
    local data = decode(response, "logout")
    if data and tostring(data.status or "") == "failure" then return false end
  end
  return true
end

-- 从最长后缀开始探测，找到当前账号下真实存在的托管区域。
local function find_zone(token, fqdn)
  local name = unfqdn(fqdn)
  local start = 1
  while true do
    local candidate = string.sub(name, start)
    if candidate == "" then break end
    local response, err = call("GET", "/Zone/" .. candidate, nil, token)
    if err then return nil, err end
    if response.ok then
      local data = decode(response, "get zone")
      if data and tostring(data.status or "") == "success" then
        return candidate
      end
    end
    local dot = string.find(name, ".", start, true)
    if not dot then break end
    start = dot + 1
  end
  return nil, "dyn could not find a managed zone for " .. name
end

local function publish(token, zone, note)
  local response, err = call("PUT", "/Zone/" .. zone, {
    publish = true,
    notes = note,
  }, token)
  if err then return nil, err end
  local data, decodeErr = decode(response, "publish zone")
  if decodeErr then return nil, decodeErr end
  if not response.ok or tostring(data.status or "") == "failure" then
    return nil, "dyn publish zone failed: " .. describe(data, response)
  end
  return true
end

local function update(ctx, remove)
  local token, loginErr = login(ctx)
  if loginErr then return nil, loginErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone, zoneErr = find_zone(token, fqdn)
  if zoneErr then
    logout(token)
    return nil, zoneErr
  end

  local action = remove and "delete" or "create"
  local path = "/TXTRecord/" .. zone .. "/" .. fqdn .. "."
  local response, err
  if remove then
    response, err = call("DELETE", path, nil, token)
  else
    response, err = call("POST", path, {
      rdata = { txtdata = challenge.value },
      ttl = tostring(ttl),
    }, token)
  end
  if err then
    logout(token)
    return nil, err
  end

  local ignored = false
  if remove and (response.status == 404) then
    ignored = true
  else
    local data, decodeErr = decode(response, action .. " TXT record")
    if decodeErr then
      logout(token)
      return nil, decodeErr
    end
    if not response.ok or tostring(data.status or "") == "failure" then
      local message = describe(data, response)
      local lower = string.lower(message)
      if remove and (string.find(lower, "not found", 1, true)
        or string.find(lower, "no such", 1, true)
        or string.find(lower, "does not exist", 1, true)) then
        ignored = true
      else
        logout(token)
        return nil, "dyn " .. action .. " TXT record failed: " .. message
      end
    end
  end

  local note = remove and "Removed TXT record for ACME dns-01 challenge using LACTSSL-Lite"
    or "Added TXT record for ACME dns-01 challenge using LACTSSL-Lite"
  local published, publishErr = publish(token, zone, note)
  logout(token)
  if not published then return nil, publishErr end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  return update(ctx, false)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, err = update(ctx, true)
  if not ok then return nil, err end
  return true
end

return plugin
