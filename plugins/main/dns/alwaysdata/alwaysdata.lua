-- lactssl-plugin-files: {"i18n.json":"f9ade7ff6b213410c0a9e0ca54713714361c4f87cfe955c166f30480e4d2d8cd","plugin.json":"89334eedcf8f51368e8ac7c0325734f359f5f68eb3f44dc1ac9e6a378d6aed82"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "alwaysdata",
  name = "Alwaysdata",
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
            key = "alwaysdata_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            secret = true,
            type = "password",
          },
          {
            key = "alwaysdata_account",
            label = "Account",
            type = "text",
          },
        },
        id = "alwaysdata",
        name = "Alwaysdata",
      },
    },
  },
}

local base_url = "https://api.alwaysdata.com/v1"
local default_ttl = 300

local function client(ctx)
  local cfg = ctx.config or {}
  local api_key = lactssl.cfg.string(cfg, "alwaysdata_api_key", "")
  if api_key == "" then return nil, "alwaysdata: alwaysdata_api_key is required" end
  local account = lactssl.cfg.string(cfg, "alwaysdata_account", "")
  local user = api_key
  if account ~= "" then user = api_key .. "account=" .. account end
  return {
    api_key = api_key,
    authorization = lactssl.util.basic_auth(user, ""),
  }
end

local function request(ctx, method, path, options)
  options = options or {}
  local auth, err = client(ctx)
  if not auth then return nil, err end
  return lactssl.http.request({
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = auth.authorization,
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
  local res, err = request(ctx, "GET", "/domain/")
  if err then return nil, err end
  if not res.ok then return nil, "alwaysdata: list domains failed: " .. tostring(res.body) end
  local domains, decodeErr = lactssl.json.decode(res.body)
  if decodeErr then return nil, decodeErr end
  if type(domains) ~= "table" then return nil, "alwaysdata: invalid domains response" end

  local by_name = {}
  for _, item in ipairs(domains) do
    if item.name then by_name[string.lower(item.name)] = item end
  end

  for _, candidate in ipairs(suffix_candidates(domain)) do
    local zone = by_name[string.lower(candidate)]
    if zone ~= nil then return zone end
  end
  return nil, "alwaysdata: no domain found for " .. domain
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

  local res, httpErr = request(ctx, "POST", "/record/", {
    json = {
      domain = zone.id,
      name = sub,
      type = "TXT",
      value = challenge.value,
      ttl = default_ttl,
      annotation = "lactssl",
    },
  })
  if httpErr then return nil, httpErr end
  if not res.ok then return nil, "alwaysdata: create record failed: " .. tostring(res.body) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local zone, err = find_zone(ctx, ctx.domain)
  if not zone then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local sub = subdomain(challenge.fqdn, zone.name)

  local res, httpErr = request(ctx, "GET", "/record/", {
    query = { domain = tostring(zone.id), name = sub },
  })
  if httpErr then return nil, httpErr end
  if not res.ok then return nil, "alwaysdata: list records failed: " .. tostring(res.body) end
  local records, decodeErr = lactssl.json.decode(res.body)
  if decodeErr then return nil, decodeErr end
  if type(records) ~= "table" then return true end

  for _, record in ipairs(records) do
    if record.type == "TXT" and record.value == challenge.value then
      local del, delErr = request(ctx, "DELETE", "/record/" .. tostring(record.id) .. "/")
      if delErr then return nil, delErr end
      if not del.ok and del.status ~= 404 then
        return nil, "alwaysdata: delete record failed: " .. tostring(del.body)
      end
    end
  end
  return true
end

return plugin
