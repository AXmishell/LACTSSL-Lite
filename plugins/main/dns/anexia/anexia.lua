-- lactssl-plugin-files: {"i18n.json":"1407374996fc4b95c45cb005462c20518de61b451f5eafed5cfa7b462fcd383a","plugin.json":"175f481db0c7c81a9bcaeba10365e830e20258ea7885972a680406e1e60c6824"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "anexia",
  name = "Anexia CloudDNS",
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
            key = "anexia_token",
            label = "",
            label_key = "meta.field.token.label",
            secret = true,
            type = "password",
          },
          {
            key = "anexia_api_url",
            label = "",
            label_key = "meta.field.api_url.label",
            type = "text",
          },
        },
        id = "anexia",
        name = "Anexia CloudDNS",
      },
    },
  },
}

local default_base_url = "https://engine.anexia-it.com"
local default_ttl = 300

local function client(ctx)
  local cfg = ctx.config or {}
  local token = lactssl.cfg.string(cfg, "anexia_token", "")
  if token == "" then return nil, "anexia: anexia_token is required" end
  local base_url = lactssl.cfg.string(cfg, "anexia_api_url", "")
  if base_url == "" then base_url = default_base_url end
  return {
    token = token,
    base_url = string.gsub(base_url, "/+$", ""),
  }
end

local function request(ctx, method, path, options)
  options = options or {}
  local auth, err = client(ctx)
  if not auth then return nil, err end
  return lactssl.http.request({
    method = method,
    url = auth.base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Token " .. auth.token,
    },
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

-- Anexia has no zone list endpoint, so probe the zone path from the most
-- specific suffix down until the API accepts one.
local function find_zone(ctx, fqdn)
  local host = string.gsub(fqdn, "%.$", "")
  for _, candidate in ipairs(suffix_candidates(host)) do
    local res, err = request(ctx, "GET", "/api/clouddns/v1/zone.json/" .. candidate)
    if err then return nil, err end
    if res.ok then return candidate end
  end
  return nil, "anexia: could not find zone for " .. fqdn
end

local function record_name(fqdn, zone)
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
  local challenge = lactssl.record.get(ctx)
  local zone, err = find_zone(ctx, challenge.fqdn)
  if not zone then return nil, err end
  local name = record_name(challenge.fqdn, zone)

  local res, httpErr = request(ctx, "POST",
    "/api/clouddns/v1/zone.json/" .. zone .. "/records", {
      json = { name = name, type = "TXT", rdata = challenge.value, ttl = default_ttl },
    })
  if httpErr then return nil, httpErr end
  if not res.ok then return nil, "anexia: create record failed: " .. tostring(res.body) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone_name, err = find_zone(ctx, challenge.fqdn)
  if not zone_name then return nil, err end
  local name = record_name(challenge.fqdn, zone_name)

  local res, httpErr = request(ctx, "GET", "/api/clouddns/v1/zone.json/" .. zone_name)
  if httpErr then return nil, httpErr end
  if not res.ok then return nil, "anexia: get zone failed: " .. tostring(res.body) end
  local zone, decodeErr = lactssl.json.decode(res.body)
  if decodeErr then return nil, decodeErr end

  local revisions = zone and zone.revisions or {}
  local records = revisions[1] and revisions[1].records or {}

  for _, record in ipairs(records) do
    if record.type == "TXT" and record.name == name and
      (record.rdata == challenge.value or record.rdata == '"' .. challenge.value .. '"') then
      local del, delErr = request(ctx, "DELETE",
        "/api/clouddns/v1/zone.json/" .. zone_name .. "/records/" .. tostring(record.identifier))
      if delErr then return nil, delErr end
      if not del.ok and del.status ~= 404 then
        return nil, "anexia: delete record failed: " .. tostring(del.body)
      end
    end
  end
  return true
end

return plugin
