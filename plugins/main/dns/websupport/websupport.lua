-- lactssl-plugin-files: {"i18n.json":"fe20bb06dc624fc63aad6ed19a6141bf14abd4c7dd6cf4bde2f1da655451f39e","plugin.json":"6b45a886cbf61f0b554cc3eea0b82a4400b36de41646581638c8358acfaf8150"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "websupport",
  name = "Websupport",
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
            key = "websupport_api_key",
            label = "API key",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "websupport_secret",
            label = "API secret",
            label_key = "meta.field.api_secret.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "websupport",
        name = "Websupport",
      },
    },
  },
}

local BASE_URL = "https://rest.websupport.sk"
local DEFAULT_TTL = 300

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

local function credentials(ctx)
  local cfg = (ctx and ctx.config) or {}
  local api_key = trim(lactssl.cfg.string(cfg, "websupport_api_key", ""))
  local secret = trim(lactssl.cfg.string(cfg, "websupport_secret", ""))
  if api_key == "" or secret == "" then
    return nil, "websupport: websupport_api_key and websupport_secret are required"
  end
  return api_key, secret
end

-- Active24/Websupport REST 签名：HMAC-SHA1(secret, "METHOD path unix")。
local function signed_request(ctx, method, path, options)
  options = options or {}
  local api_key, secret = credentials(ctx)
  if not api_key then return nil, secret end

  local now = lactssl.time.now()
  local signature = lactssl.crypto.hmac_sha1(secret, method .. " " .. path .. " " .. tostring(now))
  local headers = {
    ["Accept"] = "application/json",
    ["Accept-Language"] = "en_us",
    ["Authorization"] = lactssl.util.basic_auth(api_key, signature),
    ["Date"] = lactssl.time.format(now, "2006-01-02T15:04:05Z07:00"),
  }

  return lactssl.http.request({
    method = method,
    url = BASE_URL .. path,
    headers = headers,
    query = options.query,
    json = options.json,
    timeout_ms = 30000,
  })
end

local function suffix_candidates(host)
  local labels = {}
  for label in string.gmatch(host, "[^.]+") do labels[#labels + 1] = label end
  local out = {}
  for i = 1, #labels do out[#out + 1] = table.concat(labels, ".", i, #labels) end
  return out
end

local function find_service(ctx, domain)
  local res, err = signed_request(ctx, "GET", "/v1/user/self/service")
  if err then return nil, err end
  if not res.ok then return nil, "websupport: list services failed: " .. describe(res) end
  local decoded, decodeErr = lactssl.json.decode(res.body or "")
  if decodeErr then return nil, "websupport: invalid services response" end
  local services = decoded and decoded.items or nil
  if type(services) ~= "table" then return nil, "websupport: invalid services response" end

  local by_name = {}
  for _, service in ipairs(services) do
    if service.serviceName == "domain" and service.name then
      by_name[string.lower(service.name)] = service.id
    end
  end

  for _, candidate in ipairs(suffix_candidates(domain)) do
    local id = by_name[string.lower(candidate)]
    if id ~= nil then return id, candidate end
  end
  return nil, "websupport: no domain service found for " .. domain
end

local function subdomain(fqdn, zone)
  local f = strip_dot(fqdn)
  if f == zone then return "@" end
  local suffix = "." .. zone
  if string.sub(f, -#suffix) == suffix then
    return string.sub(f, 1, #f - #suffix)
  end
  return f
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local service_id, zone_or_err = find_service(ctx, strip_dot(ctx.domain or ""))
  if not service_id then return nil, zone_or_err end
  local zone = zone_or_err

  local challenge = lactssl.record.get(ctx)
  local sub = subdomain(challenge.fqdn, zone)

  local res, err = signed_request(ctx, "POST", "/v2/service/" .. tostring(service_id) .. "/dns/record", {
    json = { type = "TXT", name = sub, content = challenge.value, ttl = DEFAULT_TTL },
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "websupport: create record failed: " .. describe(res)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local service_id, zone_or_err = find_service(ctx, strip_dot(ctx.domain or ""))
  if not service_id then return nil, zone_or_err end
  local zone = zone_or_err

  local challenge = lactssl.record.get(ctx)
  local sub = subdomain(challenge.fqdn, zone)
  local fqdn = strip_dot(challenge.fqdn)

  local res, err = signed_request(ctx, "GET", "/v2/service/" .. tostring(service_id) .. "/dns/record", {
    query = {
      ["filters[name]"] = sub,
      ["filters[type][]"] = "TXT",
      ["filters[content]"] = challenge.value,
    },
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "websupport: list records failed: " .. describe(res)
  end
  local decoded, decodeErr = lactssl.json.decode(res.body or "")
  if decodeErr then return nil, "websupport: invalid records response" end
  local records = decoded and decoded.data or {}
  if type(records) ~= "table" then return true end

  for _, record in ipairs(records) do
    if record.type == "TXT" and record.content == challenge.value and
      (record.name == sub or record.name == fqdn) and record.id ~= nil then
      local del, delErr = signed_request(ctx, "DELETE",
        "/v2/service/" .. tostring(service_id) .. "/dns/record/" .. tostring(record.id))
      if delErr then return nil, delErr end
      if not del.ok and del.status ~= 404 then
        return nil, "websupport: delete record failed: " .. describe(del)
      end
    end
  end
  return true
end

return plugin
