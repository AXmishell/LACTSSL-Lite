-- lactssl-plugin-files: {"i18n.json":"01f576040c91d692dde75e4cdf78b76d23e31792b0ef02954869fdb0fd448f74","plugin.json":"1ae774095eb304ffe54bbd529069378ae8acc29f4892d9779d08fa4b65ca4dd7"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "infoblox",
  name = "Infoblox",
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
            key = "infoblox_dns_view",
            label = "DNS View",
            type = "text",
          },
          {
            key = "infoblox_wapi_version",
            label = "Wapi Version",
            type = "text",
          },
          {
            key = "infoblox_port",
            label = "Port",
            type = "text",
          },
          {
            key = "infoblox_ssl_verify",
            label = "Ssl Verify",
            type = "text",
          },
          {
            key = "infoblox_ca_certificate",
            label = "Ca Certificate",
            type = "text",
          },
          {
            key = "infoblox_host",
            label = "Host",
            type = "text",
          },
          {
            key = "infoblox_username",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "infoblox_password",
            label = "",
            label_key = "meta.field.password.label",
            secret = true,
            type = "password",
          },
        },
        id = "infoblox",
        name = "Infoblox",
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

local function check_credentials(ctx)
  local config = ctx.config or {}
  if lactssl.cfg.string(config, "infoblox_host", "") == "" then
    return nil, "infoblox host is required"
  end
  if lactssl.cfg.string(config, "infoblox_username", "") == "" then
    return nil, "infoblox username is required"
  end
  if lactssl.cfg.string(config, "infoblox_password", "") == "" then
    return nil, "infoblox password is required"
  end
  return true
end

local function base_url(ctx)
  local host = lactssl.cfg.string(ctx.config or {}, "infoblox_host", "")
  local scheme, rest = string.match(host, "^(https?)://(.+)$")
  if not scheme then
    scheme = "https"
    rest = host
  end
  rest = string.gsub(rest, "/+$", "")

  local port = lactssl.cfg.string(ctx.config or {}, "infoblox_port", "443")
  if port == "" then port = "443" end
  if not string.find(rest, ":", 1, true) then
    rest = rest .. ":" .. port
  end
  return scheme .. "://" .. rest
end

local function wapi_path(ctx)
  local version = lactssl.cfg.string(ctx.config or {}, "infoblox_wapi_version", "2.11")
  if version == "" then version = "2.11" end
  if string.sub(version, 1, 1) ~= "v" then version = "v" .. version end
  return "/wapi/" .. version
end

local function skip_verify(ctx)
  local value = lactssl.cfg.string(ctx.config or {}, "infoblox_ssl_verify", "true")
  return lower(value) == "false" or value == "0"
end

local function api_request(ctx, method, path, query, payload)
  local config = ctx.config or {}
  local username = lactssl.cfg.string(config, "infoblox_username", "")
  local password = lactssl.cfg.string(config, "infoblox_password", "")

  local options = {
    method = method,
    url = base_url(ctx) .. wapi_path(ctx) .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = lactssl.util.basic_auth(username, password),
    },
    timeout_ms = 30000,
    skip_verify = skip_verify(ctx),
  }
  if query ~= nil then options.query = query end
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
    return nil, "infoblox " .. action .. " returned invalid JSON"
  end
  return data
end

local function dns_view(ctx)
  local view = lactssl.cfg.string(ctx.config or {}, "infoblox_dns_view", "External")
  if view == "" then view = "External" end
  return view
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)

  local response, err = api_request(ctx, "POST", "/record:txt", nil, {
    name = fqdn,
    text = challenge.value,
    view = dns_view(ctx),
    ttl = ttl,
    comment = "lego",
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "infoblox create TXT record failed: " .. describe(response)
  end
  return true
end

local function list_txt(ctx, fqdn, challenge_value)
  local query = { name = fqdn, view = dns_view(ctx) }
  if challenge_value ~= nil then query.text = challenge_value end
  local response, err = api_request(ctx, "GET", "/record:txt", query, nil)
  if err then return nil, err end
  if response.status == 404 then return {} end
  if not response.ok then
    if challenge_value ~= nil then
      -- Some WAPI versions reject the text filter. Fall back to name + view.
      return list_txt(ctx, fqdn, nil)
    end
    return nil, "infoblox list TXT records failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list TXT records")
  if decodeErr then return nil, decodeErr end
  if type(data) ~= "table" then return {} end
  return data
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)

  local records, listErr = list_txt(ctx, fqdn, challenge.value)
  if not records then return nil, listErr end

  for _, record in ipairs(records) do
    local text = tostring(record.text or "")
    local ref = record._ref
    if ref ~= nil and ref ~= ""
      and (text == challenge.value or text == '"' .. challenge.value .. '"') then
      local response, err = api_request(ctx, "DELETE", "/" .. tostring(ref), nil, nil)
      if err then return nil, err end
      if response.status ~= 404 and not response.ok then
        return nil, "infoblox delete TXT record failed: " .. describe(response)
      end
    end
  end
  return true
end

return plugin
