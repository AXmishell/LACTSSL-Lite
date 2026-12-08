-- lactssl-plugin-files: {"i18n.json":"d91376990e05cd8ab87270f457140d517f8638fe346c4db74e4abf09e0c7dffa","plugin.json":"792a686e00a1c5598e5ed94096dfa2d7d8a4f72e44c858ce5447d8cbc7b86104"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "ionoscloud",
  name = "IONOS Cloud",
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
            key = "ionoscloud_api_token",
            label = "",
            label_key = "meta.field.api_token.label",
            required = true,
            type = "password",
          },
        },
        id = "ionoscloud",
        name = "IONOS Cloud",
      },
    },
  },
}

local base_url = "https://dns.de-fra.ionos.com"
local TTL = 120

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

local function describe(response)
  return "HTTP " .. tostring((response and response.status) or 0) .. " "
    .. lactssl.util.truncate_utf8(((response and response.body) or ""), 400)
end

local function headers(token, json)
  local value = {
    ["Authorization"] = "Bearer " .. token,
    ["Accept"] = "application/json",
  }
  if json then value["Content-Type"] = "application/json" end
  return value
end

local function request_json(ctx, method, path, query, payload)
  local token = lactssl.cfg.string(ctx.config or {}, "ionoscloud_api_token", "")
  if token == "" then return nil, "ionoscloud API token is required" end
  local response, err = lactssl.http.request({
    method = method,
    url = base_url .. path,
    query = query,
    headers = headers(token, payload ~= nil),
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
    return nil, "ionoscloud API " .. describe(response)
  end
  return data or {}
end

local function find_zone(ctx, fqdn)
  local data, err = request_json(ctx, "GET", "/zones")
  if not data then return nil, err end
  local items = data.items
  if type(items) ~= "table" then items = {} end
  local best = nil
  for _, item in ipairs(items) do
    if type(item) == "table" then
      local props = item.properties or {}
      local name = props.zoneName or ""
      if item.id and suffix_match(fqdn, name) then
        if not best or #name > #(best.properties.zoneName or "") then
          best = item
        end
      end
    end
  end
  if not best then return nil, "ionoscloud zone not found for " .. trim_dot(fqdn) end
  return best
end

local function list_records(ctx, zoneID)
  local data, err = request_json(ctx, "GET",
    "/zones/" .. lactssl.encoding.url_path_escape(zoneID) .. "/records")
  if not data then return nil, err end
  local records = data.items or data.records
  if type(records) ~= "table" then records = {} end
  return records
end

local function change(ctx, clear)
  local challenge = lactssl.record.get(ctx)
  local fqdn = trim_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(ctx, fqdn)
  if not zone then return nil, zoneErr end
  local zoneName = trim_dot((zone.properties or {}).zoneName or "")
  if zoneName == "" or lower(fqdn) == lower(zoneName) then
    return nil, "ionoscloud challenge FQDN must be inside a zone"
  end
  local subDomain = string.sub(fqdn, 1, #fqdn - #zoneName - 1)

  if clear then
    local records, listErr = list_records(ctx, zone.id)
    if not records then return nil, listErr end
    local deleted = 0
    for _, record in ipairs(records) do
      local props = (type(record) == "table" and record.properties) or {}
      local recordName = lower(props.name or "")
      if record.id and (recordName == lower(subDomain) or recordName == lower(fqdn))
        and props.type == "TXT" and props.content == challenge.value then
        local response, err = lactssl.http.request({
          method = "DELETE",
          url = base_url .. "/zones/" .. lactssl.encoding.url_path_escape(zone.id)
            .. "/records/" .. lactssl.encoding.url_path_escape(record.id),
          headers = headers(lactssl.cfg.string(ctx.config or {}, "ionoscloud_api_token", ""), false),
          timeout_ms = 30000,
        })
        if err then return nil, err end
        if not response.ok and response.status ~= 404 then
          return nil, "ionoscloud delete record failed: " .. describe(response)
        end
        deleted = deleted + 1
      end
    end
    if deleted == 0 then
      lactssl.log.debug("ionoscloud: no TXT record matched " .. fqdn)
    end
    return true
  end

  local _, createErr = request_json(ctx, "POST",
    "/zones/" .. lactssl.encoding.url_path_escape(zone.id) .. "/records", nil, {
      properties = {
        name = subDomain,
        type = "TXT",
        content = challenge.value,
        ttl = TTL,
      },
    })
  if createErr then return nil, createErr end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, true) end

return plugin
