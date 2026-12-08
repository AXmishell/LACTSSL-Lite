-- lactssl-plugin-files: {"i18n.json":"f1fce99c3650cd7640ae0dc160c70090c742ef0a9757c477e132490de16fe08f","plugin.json":"db848a87f0a47f11b1c6ea056c1e702083ff9a5fcb0669a854c9342657693871"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "active24",
  name = "Active24",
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
            key = "active24_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "active24_secret",
            label = "",
            label_key = "meta.field.api_secret.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "active24",
        name = "Active24",
      },
    },
  },
}

local base_url = "https://rest.active24.cz"
local default_ttl = 300

local function credentials(ctx)
  local cfg = ctx.config or {}
  local api_key = lactssl.cfg.string(cfg, "active24_api_key", "")
  local secret = lactssl.cfg.string(cfg, "active24_secret", "")
  if api_key == "" or secret == "" then
    return nil, "active24: active24_api_key and active24_secret are required"
  end
  return api_key, secret
end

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
    url = base_url .. path,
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
  if not res.ok then return nil, "active24: list services failed: " .. tostring(res.body) end
  local decoded, decodeErr = lactssl.json.decode(res.body)
  if decodeErr then return nil, decodeErr end
  local services = decoded and decoded.items or nil
  if type(services) ~= "table" then return nil, "active24: invalid services response" end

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
  return nil, "active24: no domain service found for " .. domain
end

local function subdomain(fqdn, zone)
  local f = string.gsub(fqdn, "%.$", "")
  if f == zone then return "@" end
  local suffix = "." .. zone
  if string.sub(f, -#suffix) == suffix then
    return string.sub(f, 1, #f - #suffix)
  end
  return f
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local service_id, zone_or_err = find_service(ctx, ctx.domain)
  if not service_id then return nil, zone_or_err end
  local zone = zone_or_err

  local challenge = lactssl.record.get(ctx)
  local sub = subdomain(challenge.fqdn, zone)

  local res, err = signed_request(ctx, "POST", "/v2/service/" .. tostring(service_id) .. "/dns/record", {
    json = { type = "TXT", name = sub, content = challenge.value, ttl = default_ttl },
  })
  if err then return nil, err end
  if not res.ok then return nil, "active24: create record failed: " .. tostring(res.body) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local service_id, zone_or_err = find_service(ctx, ctx.domain)
  if not service_id then return nil, zone_or_err end
  local zone = zone_or_err

  local challenge = lactssl.record.get(ctx)
  local sub = subdomain(challenge.fqdn, zone)

  local res, err = signed_request(ctx, "GET", "/v2/service/" .. tostring(service_id) .. "/dns/record", {
    query = {
      ["filters[name]"] = sub,
      ["filters[type][]"] = "TXT",
      ["filters[content]"] = challenge.value,
    },
  })
  if err then return nil, err end
  if not res.ok then return nil, "active24: list records failed: " .. tostring(res.body) end
  local decoded, decodeErr = lactssl.json.decode(res.body)
  if decodeErr then return nil, decodeErr end
  local records = decoded and decoded.data or {}
  if type(records) ~= "table" then return true end

  local fqdn = string.gsub(challenge.fqdn, "%.$", "")
  for _, record in ipairs(records) do
    if record.type == "TXT" and record.content == challenge.value and
      (record.name == sub or record.name == fqdn) then
      local del, delErr = signed_request(ctx, "DELETE",
        "/v2/service/" .. tostring(service_id) .. "/dns/record/" .. tostring(record.id))
      if delErr then return nil, delErr end
      if not del.ok and del.status ~= 404 then
        return nil, "active24: delete record failed: " .. tostring(del.body)
      end
    end
  end
  return true
end

return plugin
