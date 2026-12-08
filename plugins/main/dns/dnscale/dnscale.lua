-- lactssl-plugin-files: {"i18n.json":"5742c95682bf4ab31eee540ca1fb3a0650b32e317fcb059e16caf720c772b937","plugin.json":"52e8f65bda71308947931c45fa0ba36a892f3f2105dc65bae041b72a5262cdec"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "dnscale",
  name = "DNScale",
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
            key = "dnscale_api_token",
            label = "API token",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "dnscale",
        name = "DNScale",
      },
    },
  },
}

local base_url = "https://api.dnscale.eu"

local function trim_dot(value)
  return (string.gsub(lactssl.util.trim(value or ""), "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function candidates(fqdn)
  local labels = {}
  for label in string.gmatch(trim_dot(fqdn), "[^.]+") do labels[#labels + 1] = label end
  local names = {}
  for i = 1, #labels - 1 do
    names[#names + 1] = table.concat(labels, ".", i, #labels)
  end
  return names
end

local function headers(token)
  return {
    ["Authorization"] = "Bearer " .. token,
    ["Accept"] = "application/json",
  }
end

local function json_headers(token)
  local value = headers(token)
  value["Content-Type"] = "application/json"
  return value
end

local function find_zone(token, fqdn)
  local zones = {}
  local offset = 0
  for _ = 1, 50 do
    local response, err = lactssl.http.request({
      method = "GET",
      url = base_url .. "/v1/zones",
      query = { limit = "100", offset = tostring(offset) },
      headers = headers(token),
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if not response.ok then
      return nil, "dnscale list zones failed: " .. string.sub(response.body or "", 1, 300)
    end
    local data, decodeErr = lactssl.json.decode(response.body or "")
    if decodeErr or type(data) ~= "table" then
      return nil, "dnscale list zones returned invalid JSON"
    end
    local payload = data.data or {}
    local page = payload.zones or {}
    for i = 1, #page do zones[#zones + 1] = page[i] end
    local pagination = payload.pagination or {}
    if not pagination.has_more or #page == 0 then break end
    offset = offset + 100
  end
  for _, name in ipairs(candidates(fqdn)) do
    for _, zone in ipairs(zones) do
      if lower(trim_dot(zone.name)) == lower(name) then return zone end
    end
  end
  return nil, "dnscale zone not found for " .. fqdn
end

local function change(ctx, clear)
  local token = lactssl.cfg.string(ctx.config or {}, "dnscale_api_token", "")
  if token == "" then return nil, "dnscale API token is required" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = trim_dot(challenge.fqdn)
  local zone, err = find_zone(token, fqdn)
  if err then return nil, err end
  local zoneID = tostring(zone.id or "")
  if zoneID == "" then return nil, "dnscale zone has no id" end
  local escapedZone = lactssl.encoding.url_path_escape(zoneID)
  local response, httpErr
  if clear then
    response, httpErr = lactssl.http.request({
      method = "DELETE",
      url = base_url .. "/v1/zones/" .. escapedZone .. "/records/by-name/"
        .. lactssl.encoding.url_path_escape(fqdn) .. "/TXT",
      query = { content = challenge.value },
      headers = headers(token),
      timeout_ms = 30000,
    })
  else
    response, httpErr = lactssl.http.request({
      method = "POST",
      url = base_url .. "/v1/zones/" .. escapedZone .. "/records",
      headers = json_headers(token),
      json = {
        name = fqdn,
        type = "TXT",
        content = challenge.value,
        ttl = 120,
      },
      timeout_ms = 30000,
    })
  end
  if httpErr then return nil, httpErr end
  if clear and response.status == 404 then return true end
  if not response.ok then
    return nil, "dnscale " .. (clear and "delete" or "create") .. " record failed: "
      .. string.sub(response.body or "", 1, 300)
  end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, true) end

return plugin
