-- lactssl-plugin-files: {"i18n.json":"c504418fb4f814b51de9f007131521c5bb74a8377d0d65a443ddeefcb66a6c5d","plugin.json":"dd9d5fd6aaa0ae753df4018afb16085c2427e73cf358fd4f7fe327862e7929af"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "auroradns",
  name = "Aurora DNS",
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
            key = "aurora_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            secret = true,
            type = "password",
          },
          {
            key = "aurora_secret",
            label = "",
            label_key = "meta.field.api_secret.label",
            secret = true,
            type = "password",
          },
          {
            key = "aurora_endpoint",
            label = "Endpoint",
            type = "text",
          },
        },
        id = "auroradns",
        name = "Aurora DNS",
      },
    },
  },
}

local default_base_url = "https://api.auroradns.eu"
local default_ttl = 300

local function credentials(ctx)
  local cfg = ctx.config or {}
  local api_key = lactssl.cfg.string(cfg, "aurora_api_key", "")
  local secret = lactssl.cfg.string(cfg, "aurora_secret", "")
  if api_key == "" or secret == "" then
    return nil, "auroradns: aurora_api_key and aurora_secret are required"
  end
  local endpoint = lactssl.cfg.string(cfg, "aurora_endpoint", "")
  if endpoint == "" then endpoint = default_base_url end
  return {
    api_key = api_key,
    secret = secret,
    base_url = string.gsub(endpoint, "/+$", ""),
  }
end

local function signed_headers(auth, method, url)
  local now = lactssl.time.now()
  local stamp = lactssl.time.format_utc(now, "20060102T150405Z")
  local path = string.match(url, "^https?://[^/]+(.*)$") or "/"
  local signature = lactssl.crypto.hmac_sha256_base64(auth.secret, method .. path .. stamp)
  local token = lactssl.encoding.base64_encode(auth.api_key .. ":" .. signature)
  return {
    ["Accept"] = "application/json",
    ["X-AuroraDNS-Date"] = stamp,
    ["Authorization"] = "AuroraDNSv1 " .. token,
  }
end

local function request(ctx, method, path, options)
  options = options or {}
  local auth, err = credentials(ctx)
  if not auth then return nil, err end
  local url = auth.base_url .. path
  return lactssl.http.request({
    method = method,
    url = url,
    headers = signed_headers(auth, method, url),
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
  local res, err = request(ctx, "GET", "/zones")
  if err then return nil, err end
  if not res.ok then return nil, "auroradns: list zones failed: " .. tostring(res.body) end
  local zones, decodeErr = lactssl.json.decode(res.body)
  if decodeErr then return nil, decodeErr end
  if type(zones) ~= "table" then return nil, "auroradns: invalid zones response" end

  local by_name = {}
  for _, zone in ipairs(zones) do
    if zone.name then by_name[string.lower(zone.name)] = zone end
  end

  for _, candidate in ipairs(suffix_candidates(domain)) do
    local zone = by_name[string.lower(candidate)]
    if zone ~= nil then return zone end
  end
  return nil, "auroradns: no zone found for " .. domain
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
  local sub = subdomain(challenge.fqdn, zone.name)

  local res, httpErr = request(ctx, "POST", "/zones/" .. tostring(zone.id) .. "/records", {
    json = { type = "TXT", name = sub, content = challenge.value, ttl = default_ttl },
  })
  if httpErr then return nil, httpErr end
  if not res.ok then return nil, "auroradns: create record failed: " .. tostring(res.body) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local zone, err = find_zone(ctx, ctx.domain)
  if not zone then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local sub = subdomain(challenge.fqdn, zone.name)

  local res, httpErr = request(ctx, "GET", "/zones/" .. tostring(zone.id) .. "/records")
  if httpErr then return nil, httpErr end
  if not res.ok then return nil, "auroradns: list records failed: " .. tostring(res.body) end
  local records, decodeErr = lactssl.json.decode(res.body)
  if decodeErr then return nil, decodeErr end
  if type(records) ~= "table" then return true end

  for _, record in ipairs(records) do
    if record.type == "TXT" and record.name == sub and record.content == challenge.value then
      local del, delErr = request(ctx, "DELETE",
        "/zones/" .. tostring(zone.id) .. "/records/" .. tostring(record.id))
      if delErr then return nil, delErr end
      if not del.ok and del.status ~= 404 then
        return nil, "auroradns: delete record failed: " .. tostring(del.body)
      end
    end
  end
  return true
end

return plugin
