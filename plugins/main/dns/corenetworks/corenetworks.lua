-- lactssl-plugin-files: {"i18n.json":"cae68fad40e3ccbe0d8f0b4e6f38679f735af11da2ac4b02b7005b002c9d1673","plugin.json":"7898081fed18f07d2ec9e53cfa1183e49d018ab043876c6b00495c904d2e169d"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "corenetworks",
  name = "Core-Networks",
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
            key = "corenetworks_login",
            label = "Login",
            required = true,
            type = "text",
          },
          {
            key = "corenetworks_password",
            label = "",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "corenetworks",
        name = "Core-Networks",
      },
    },
  },
}

local base_url = "https://beta.api.core-networks.de"

local function trim_dot(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function truncate(text)
  text = lactssl.util.trim(text or "")
  if #text > 300 then
    return string.sub(text, 1, 300) .. "..."
  end
  return text
end

local function decode(body)
  if not body or lactssl.util.trim(body) == "" then
    return nil
  end
  return lactssl.json.decode(body)
end

local function candidates(fqdn)
  local domain = trim_dot(fqdn)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do
    labels[#labels + 1] = label
  end
  local out = {}
  if #labels >= 2 then
    for index = 1, #labels - 1 do
      if string.sub(labels[index], 1, 1) ~= "_" then
        local suffix = {}
        for position = index, #labels do
          suffix[#suffix + 1] = labels[position]
        end
        out[#out + 1] = lactssl.util.join(suffix, ".")
      end
    end
  end
  return out
end

local function subdomain(fqdn, zone)
  local name = trim_dot(fqdn)
  local apex = trim_dot(zone)
  if string.lower(name) == string.lower(apex) then
    return "@"
  end
  local suffix = "." .. apex
  if string.lower(string.sub(name, -#suffix)) == string.lower(suffix) then
    return string.sub(name, 1, #name - #suffix)
  end
  return name
end

local function credentials(ctx)
  local cfg = ctx.config or {}
  local login = lactssl.cfg.string(cfg, "corenetworks_login", "")
  local password = lactssl.cfg.string(cfg, "corenetworks_password", "")
  if login == "" or password == "" then
    return nil, nil, "corenetworks login and password are required"
  end
  return login, password
end

local function get_token(ctx)
  local login, password, credErr = credentials(ctx)
  if credErr then return nil, credErr end
  local res, err = lactssl.http.request({
    method = "POST",
    url = base_url .. "/auth/token",
    headers = { ["Accept"] = "application/json" },
    json = { login = login, password = password },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "corenetworks login failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  local payload = decode(res.body)
  if type(payload) ~= "table" or type(payload.token) ~= "string" or payload.token == "" then
    return nil, "corenetworks login response has no token"
  end
  return payload.token
end

local function find_zone(ctx, token, fqdn)
  local res, err = lactssl.http.request({
    method = "GET",
    url = base_url .. "/dnszones",
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. token,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "corenetworks list zones failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  local zones = decode(res.body)
  if type(zones) ~= "table" then
    return nil, "corenetworks list zones response is invalid"
  end
  for _, candidate in ipairs(candidates(fqdn)) do
    for _, zone in ipairs(zones) do
      if type(zone) == "table" and type(zone.name) == "string"
        and string.lower(trim_dot(zone.name)) == string.lower(candidate) then
        return trim_dot(zone.name)
      end
    end
  end
  return nil, "corenetworks: could not find zone for " .. trim_dot(fqdn)
end

local function record_payload(fqdn, zone, value)
  return {
    name = subdomain(fqdn, zone),
    ttl = 3600,
    type = "TXT",
    data = value,
  }
end

local function commit(ctx, token, zone, action, payload)
  local options = {
    method = "POST",
    url = base_url .. "/dnszones/" .. lactssl.encoding.url_path_escape(zone) .. "/records/" .. action,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. token,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then
    options.json = payload
  end
  local res, err = lactssl.http.request(options)
  if err then return nil, err end
  if not res.ok then
    return nil, "corenetworks " .. action .. " failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  return true
end

local function commit_zone(ctx, token, zone)
  return commit(ctx, token, zone, "commit", nil)
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local token, tokenErr = get_token(ctx)
  if tokenErr then return nil, tokenErr end
  local zone, zoneErr = find_zone(ctx, token, challenge.fqdn)
  if zoneErr then return nil, zoneErr end
  local ok, addErr = commit(ctx, token, zone, "", record_payload(challenge.fqdn, zone, challenge.value))
  if not ok then return nil, addErr end
  return commit_zone(ctx, token, zone)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local token, tokenErr = get_token(ctx)
  if tokenErr then return nil, tokenErr end
  local zone, zoneErr = find_zone(ctx, token, challenge.fqdn)
  if zoneErr then return nil, zoneErr end
  local ok, deleteErr = commit(ctx, token, zone, "delete", record_payload(challenge.fqdn, zone, challenge.value))
  if not ok then return nil, deleteErr end
  return commit_zone(ctx, token, zone)
end

return plugin
