-- lactssl-plugin-files: {"i18n.json":"abe509166339f47fce3cd8d892b91d7597d4f7294d757b9ca6b6fce6646ef451","plugin.json":"9170b0e13ff709e826b7a8176bbc498107d76d9c7b7cf1cd0fd1c51066f1ca4d"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "edgedns",
  name = "Akamai EdgeDNS",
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
            key = "akamai_host",
            label = "Host",
            type = "text",
          },
          {
            key = "akamai_client_token",
            label = "Client Token",
            secret = true,
            type = "password",
          },
          {
            key = "akamai_client_secret",
            label = "Client Secret",
            secret = true,
            type = "password",
          },
          {
            key = "akamai_access_token",
            label = "",
            label_key = "meta.field.token.label",
            secret = true,
            type = "password",
          },
          {
            key = "akamai_edgerc",
            label = "Edgerc",
            type = "text",
          },
          {
            key = "akamai_edgerc_section",
            label = "Edgerc Section",
            type = "text",
          },
          {
            key = "akamai_account_switch_key",
            label = "Account Switch Key",
            secret = true,
            type = "password",
          },
        },
        id = "edgedns",
        name = "Akamai EdgeDNS",
      },
    },
  },
}

local ttl = 300

local function unfqdn(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(text, 300)
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "edgedns " .. action .. " returned invalid JSON"
  end
  return data
end

local function normalize_host(value)
  local host = lactssl.util.trim(value or "")
  host = string.gsub(host, "^https?://", "")
  host = string.gsub(host, "/+$", "")
  return host
end

local function credentials(ctx)
  local config = ctx.config or {}
  local host = normalize_host(lactssl.cfg.string(config, "akamai_host", ""))
  local client_token = lactssl.cfg.string(config, "akamai_client_token", "")
  local client_secret = lactssl.cfg.string(config, "akamai_client_secret", "")
  local access_token = lactssl.cfg.string(config, "akamai_access_token", "")
  if host == "" or client_token == "" or client_secret == "" or access_token == "" then
    return nil, "edgedns requires host, client token, client secret and access token "
      .. "(the .edgerc file cannot be read from Lua plugins)"
  end
  return {
    host = host,
    client_token = client_token,
    client_secret = client_secret,
    access_token = access_token,
    account_switch_key = lactssl.cfg.string(config, "akamai_account_switch_key", ""),
  }
end

local function sha256_base64(value)
  return lactssl.encoding.base64_encode(lactssl.encoding.hex_decode(lactssl.crypto.sha256(value)))
end

local function nonce()
  local hex = lactssl.crypto.random_hex(16)
  if type(hex) ~= "string" or #hex < 32 then return "00000000-0000-4000-8000-000000000000" end
  return string.sub(hex, 1, 8) .. "-" .. string.sub(hex, 9, 12) .. "-"
    .. string.sub(hex, 13, 16) .. "-" .. string.sub(hex, 17, 20) .. "-"
    .. string.sub(hex, 21, 32)
end

-- 实现 Akamai EdgeGrid EG1-HMAC-SHA256 请求签名。
local function request(ctx, method, path, body)
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local query = ""
  if cred.account_switch_key ~= "" then
    query = "accountSwitchKey=" .. lactssl.encoding.url_encode(cred.account_switch_key)
  end
  local message_path = path .. (query ~= "" and ("?" .. query) or "")

  local timestamp = lactssl.time.format_utc(lactssl.time.now(), "20060102T15:04:05-0700")
  local auth = "EG1-HMAC-SHA256 client_token=" .. cred.client_token
    .. ";access_token=" .. cred.access_token
    .. ";timestamp=" .. timestamp
    .. ";nonce=" .. nonce() .. ";"

  local content_hash = ""
  if method == "POST" and body and body ~= "" then content_hash = sha256_base64(body) end

  local data = method .. "\t" .. "https" .. "\t" .. cred.host .. "\t" .. message_path
    .. "\t" .. "\t" .. content_hash .. "\t" .. auth
  local signing_key = lactssl.crypto.hmac_sha256_base64(cred.client_secret, timestamp)
  local signature = lactssl.crypto.hmac_sha256_base64(signing_key, data)

  local options = {
    method = method,
    url = "https://" .. cred.host .. message_path,
    headers = { ["Authorization"] = auth .. "signature=" .. signature },
    timeout_ms = 30000,
  }
  if body and body ~= "" then
    options.body = body
    options.content_type = "application/json"
  end
  return lactssl.http.request(options)
end

local function find_zone(ctx, fqdn)
  local name = string.lower(unfqdn(fqdn))
  local start = 1
  local last_error
  while true do
    local candidate = string.sub(name, start)
    if candidate == "" then break end
    local response, err = request(ctx, "GET", "/config-dns/v2/zones/" .. candidate, nil)
    if err then
      last_error = err
    elseif response.ok then
      return candidate
    else
      last_error = describe(response)
    end
    local dot = string.find(name, ".", start, true)
    if not dot then break end
    start = dot + 1
  end
  return nil, "edgedns could not find a zone for " .. name .. (last_error and (": " .. last_error) or "")
end

local function trim_quotes(value)
  local text = tostring(value or "")
  text = string.gsub(text, '^"', "")
  text = string.gsub(text, '"$', "")
  return text
end

local function record_values(data)
  local values = {}
  local rdata = data and data.rdata
  if type(rdata) == "table" then
    for _, value in ipairs(rdata) do values[#values + 1] = trim_quotes(value) end
  elseif rdata ~= nil then
    values[#values + 1] = trim_quotes(rdata)
  end
  return values
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local name = string.lower(unfqdn(challenge.fqdn))

  local zone, zoneErr = find_zone(ctx, name)
  if not zone then return nil, zoneErr end

  local path = "/config-dns/v2/zones/" .. zone .. "/names/" .. name .. "/types/TXT"
  local existing, getErr = request(ctx, "GET", path, nil)
  if getErr then return nil, getErr end

  local values = {}
  local active = true
  if existing.ok then
    local data, decodeErr = decode(existing, "get record")
    if decodeErr then return nil, decodeErr end
    values = record_values(data)
    if type(data.active) == "boolean" then active = data.active end
    for _, value in ipairs(values) do
      if value == challenge.value then return true end
    end
  elseif existing.status ~= 404 then
    return nil, "edgedns get record failed: " .. describe(existing)
  end

  values[#values + 1] = challenge.value
  local rdata = {}
  for _, value in ipairs(values) do rdata[#rdata + 1] = '"' .. value .. '"' end

  local payload = { name = name, type = "TXT", ttl = ttl, rdata = rdata }
  local response, err
  if existing.ok then
    payload.active = active
    response, err = request(ctx, "PUT", path, lactssl.json.encode(payload))
  else
    response, err = request(ctx, "POST", path, lactssl.json.encode(payload))
  end
  if err then return nil, err end
  if not response.ok then
    return nil, "edgedns save record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local name = string.lower(unfqdn(challenge.fqdn))

  local zone, zoneErr = find_zone(ctx, name)
  if not zone then return nil, zoneErr end

  local path = "/config-dns/v2/zones/" .. zone .. "/names/" .. name .. "/types/TXT"
  local existing, getErr = request(ctx, "GET", path, nil)
  if getErr then return nil, getErr end
  if existing.status == 404 then return true end
  if not existing.ok then
    return nil, "edgedns get record failed: " .. describe(existing)
  end

  local data, decodeErr = decode(existing, "get record")
  if decodeErr then return nil, decodeErr end

  local active = true
  if type(data.active) == "boolean" then active = data.active end
  local values = record_values(data)
  local remaining = {}
  for _, value in ipairs(values) do
    if value ~= challenge.value then remaining[#remaining + 1] = value end
  end
  if #remaining == #values then return true end

  if #remaining > 0 then
    local rdata = {}
    for _, value in ipairs(remaining) do rdata[#rdata + 1] = '"' .. value .. '"' end
    local response, err = request(ctx, "PUT", path, lactssl.json.encode({
      name = name,
      type = "TXT",
      ttl = ttl,
      rdata = rdata,
      active = active,
    }))
    if err then return nil, err end
    if not response.ok then
      return nil, "edgedns update record failed: " .. describe(response)
    end
    return true
  end

  local response, err = request(ctx, "DELETE", path, nil)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "edgedns delete record failed: " .. describe(response)
  end
  return true
end

return plugin
