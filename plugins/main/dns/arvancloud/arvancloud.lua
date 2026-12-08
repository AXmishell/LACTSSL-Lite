-- lactssl-plugin-files: {"i18n.json":"2198b2fb8547026ebd2010b7cdb6af68bc8581f3ef255e75c1f382643e8f9958","plugin.json":"044eb580a3de069d03b12c3a1a97a3e160ccf098308b7f0ed071ef150c570ff3"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "arvancloud",
  name = "ArvanCloud",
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
            key = "arvancloud_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "arvancloud",
        name = "ArvanCloud",
      },
    },
  },
}

local base_url = "https://napi.arvancloud.ir"
local default_ttl = 600

local function api_key(ctx)
  local value = lactssl.cfg.string(ctx.config or {}, "arvancloud_api_key", "")
  if value == "" then return nil, "arvancloud: arvancloud_api_key is required" end
  return value
end

local function request(ctx, method, path, options)
  options = options or {}
  local key, err = api_key(ctx)
  if not key then return nil, err end
  return lactssl.http.request({
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = key,
    },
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

local function find_zone(ctx, domain)
  for _, candidate in ipairs(suffix_candidates(domain)) do
    local res, err = request(ctx, "GET", "/cdn/4.0/domains/" .. candidate .. "/dns-records")
    if err then return nil, err end
    if res.ok then return candidate end
  end
  return nil, "arvancloud: no domain found for " .. domain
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
  local zone, err = find_zone(ctx, ctx.domain)
  if not zone then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local sub = subdomain(challenge.fqdn, zone)

  local res, httpErr = request(ctx, "POST", "/cdn/4.0/domains/" .. zone .. "/dns-records", {
    json = {
      type = "txt",
      name = sub,
      value = { text = challenge.value },
      ttl = default_ttl,
      upstream_https = "default",
      ip_filter_mode = { count = "single", order = "none", geo_filter = "none" },
    },
  })
  if httpErr then return nil, httpErr end
  if not res.ok then return nil, "arvancloud: create record failed: " .. tostring(res.body) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local zone, err = find_zone(ctx, ctx.domain)
  if not zone then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local sub = subdomain(challenge.fqdn, zone)

  local res, httpErr = request(ctx, "GET", "/cdn/4.0/domains/" .. zone .. "/dns-records", {
    query = { search = string.gsub(sub, "_", "") },
  })
  if httpErr then return nil, httpErr end
  if not res.ok then return nil, "arvancloud: list records failed: " .. tostring(res.body) end

  local decoded, decodeErr = lactssl.json.decode(res.body)
  if decodeErr then return nil, decodeErr end
  local records = decoded and decoded.data or {}
  if type(records) ~= "table" then return true end

  for _, record in ipairs(records) do
    local text = type(record.value) == "table" and record.value.text or nil
    if record.type == "txt" and record.name == sub and text == challenge.value then
      local del, delErr = request(ctx, "DELETE",
        "/cdn/4.0/domains/" .. zone .. "/dns-records/" .. tostring(record.id))
      if delErr then return nil, delErr end
      if not del.ok and del.status ~= 404 then
        return nil, "arvancloud: delete record failed: " .. tostring(del.body)
      end
    end
  end
  return true
end

return plugin
