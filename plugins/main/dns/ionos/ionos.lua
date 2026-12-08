-- lactssl-plugin-files: {"i18n.json":"c6276b86a0a4dbc98ae813f93f56394f09115be7f67856b6aba94dcd74bcffbf","plugin.json":"d0c5abce5d09f35fba853580ee3ecd607bd61c707822d62bff608833cc635cca"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "ionos",
  name = "IONOS",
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
            key = "ionos_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            type = "password",
          },
        },
        id = "ionos",
        name = "IONOS",
      },
    },
  },
}

local base_url = "https://api.hosting.ionos.com/dns"
local TTL = 300

local function trim_dot(value)
  return (string.gsub(lactssl.util.trim(value or ""), "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function suffix_match(fqdn, zone)
  fqdn = lower(trim_dot(fqdn))
  zone = lower(trim_dot(zone))
  if zone == "" then return false end
  return fqdn == zone or string.sub(fqdn, -#zone - 1) == "." .. zone
end

local function api_key(ctx)
  return lactssl.cfg.string(ctx.config or {}, "ionos_api_key", "")
end

local function headers(key, json)
  local value = {
    ["X-Api-Key"] = key,
    ["Accept"] = "application/json",
  }
  if json then value["Content-Type"] = "application/json" end
  return value
end

local function describe(response)
  return "HTTP " .. tostring((response and response.status) or 0) .. " "
    .. lactssl.util.truncate_utf8(((response and response.body) or ""), 400)
end

local function request_json(ctx, method, path, query, payload)
  local key = api_key(ctx)
  if key == "" then return nil, "ionos API key is required" end
  local response, err = lactssl.http.request({
    method = method,
    url = base_url .. path,
    query = query,
    headers = headers(key, payload ~= nil),
    json = payload,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local data = nil
  if lactssl.util.trim(response.body or "") ~= "" then
    local decoded = lactssl.json.decode(response.body)
    if type(decoded) == "table" then data = decoded end
  end
  if not response.ok then
    return nil, "ionos API " .. describe(response)
  end
  return data or {}
end

local function find_zone(ctx, fqdn)
  local zones, err = request_json(ctx, "GET", "/v1/zones")
  if not zones then return nil, err end
  local best = nil
  if type(zones) == "table" then
    for _, zone in ipairs(zones) do
      if type(zone) == "table" and zone.id and suffix_match(fqdn, zone.name or "") then
        if not best or #(zone.name or "") > #(best.name or "") then best = zone end
      end
    end
  end
  if not best then return nil, "ionos zone not found for " .. trim_dot(fqdn) end
  return best
end

local function unquote(value)
  local text = tostring(value or "")
  text = string.gsub(text, '^"', "")
  text = string.gsub(text, '"$', "")
  return text
end

local function list_records(ctx, zoneID, name)
  local data, err = request_json(ctx, "GET", "/v1/zones/" .. lactssl.encoding.url_path_escape(zoneID), {
    suffix = name,
    recordType = "TXT",
  })
  if not data then return nil, err end
  local records = data.records
  if type(records) ~= "table" then records = {} end
  return records
end

local function change(ctx, clear)
  local challenge = lactssl.record.get(ctx)
  local fqdn = trim_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(ctx, fqdn)
  if not zone then return nil, zoneErr end
  local records, listErr = list_records(ctx, zone.id, fqdn)
  if not records then return nil, listErr end

  if clear then
    local deleted = 0
    for _, record in ipairs(records) do
      if type(record) == "table" and record.id
        and lower(record.name or "") == lower(fqdn)
        and unquote(record.content) == challenge.value then
        local response, err = lactssl.http.request({
          method = "DELETE",
          url = base_url .. "/v1/zones/" .. lactssl.encoding.url_path_escape(zone.id)
            .. "/records/" .. lactssl.encoding.url_path_escape(record.id),
          headers = headers(api_key(ctx), false),
          timeout_ms = 30000,
        })
        if err then return nil, err end
        if not response.ok and response.status ~= 404 then
          return nil, "ionos delete record failed: " .. describe(response)
        end
        deleted = deleted + 1
      end
    end
    if deleted == 0 then
      lactssl.log.debug("ionos: no TXT record matched " .. fqdn)
    end
    return true
  end

  records[#records + 1] = {
    name = fqdn,
    type = "TXT",
    content = challenge.value,
    ttl = TTL,
  }
  local _, updateErr = request_json(ctx, "PATCH",
    "/v1/zones/" .. lactssl.encoding.url_path_escape(zone.id), nil, records)
  if updateErr then return nil, updateErr end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, true) end

return plugin
