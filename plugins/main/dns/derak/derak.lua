-- lactssl-plugin-files: {"i18n.json":"89d2e83c004cb94ebe2e4a1e3efb9c02b57767f6ff197138cb1f4d2f1bae455e","plugin.json":"80965b1cb61222517df71693be1309fa7c411b4b4fcb50720fd60ca0428bfe95"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "derak",
  name = "Derak Cloud",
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
            key = "derak_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            type = "password",
          },
          {
            key = "derak_website_id",
            label = "Website ID",
            type = "text",
          },
        },
        id = "derak",
        name = "Derak Cloud",
      },
    },
  },
}

local API_URL = "https://api.derak.cloud/v1.0"
local ZONES_URL = "https://api.derak.cloud/api/v2/service/cdn/zones"
local TTL = 120

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return string.gsub(trim(value), "%.$", "")
end

local function fail(prefix, response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  return nil, prefix .. ": HTTP " .. tostring(response and response.status or 0) .. " " .. body
end

local function auth_header(api_key)
  return { ["Authorization"] = lactssl.util.basic_auth("api", api_key), ["Accept"] = "application/json" }
end

local function list_zones(api_key)
  local response, err = lactssl.http.request({
    method = "GET",
    url = ZONES_URL,
    headers = auth_header(api_key),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("derak list zones failed", response) end

  local data, decodeErr = lactssl.json.decode(response.body)
  if decodeErr then return nil, "derak zones response is invalid: " .. tostring(decodeErr) end
  if type(data) ~= "table" or not data.success or type(data.result) ~= "table" then
    return nil, "derak zones request was not successful"
  end
  return data.result
end

local function select_zone(zones, fqdn, preferred)
  local best
  local bestLen = -1
  for _, zone in ipairs(zones) do
    local id = tostring(zone.zoneId)
    local name = strip_dot(zone.humanReadable or "")
    if preferred ~= "" and id == preferred then return id, name end
    if name ~= "" and (fqdn == name or lactssl.util.has_suffix(fqdn, "." .. name)) then
      if #name > bestLen then
        best = zone
        bestLen = #name
      end
    end
  end
  if best then return tostring(best.zoneId), strip_dot(best.humanReadable or "") end
  return nil, nil
end

local function relative_name(fqdn, zone)
  if fqdn == zone then return "" end
  if lactssl.util.has_suffix(fqdn, "." .. zone) then
    return string.sub(fqdn, 1, #fqdn - #zone - 1)
  end
  return fqdn
end

local function update(ctx, cleanup)
  local api_key = lactssl.cfg.string(ctx.config or {}, "derak_api_key", "")
  if api_key == "" then return nil, "derak api key is required" end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)

  local preferred = lactssl.cfg.string(ctx.config or {}, "derak_website_id", "")
  local zones, zonesErr = list_zones(api_key)
  local zone_id, zone_name
  if zones then
    zone_id, zone_name = select_zone(zones, fqdn, preferred)
  end
  if not zone_id then
    if preferred ~= "" then
      zone_id = preferred
    else
      return nil, zonesErr or ("derak zone not found for " .. fqdn)
    end
  end
  if not zone_name or zone_name == "" then
    zone_name = strip_dot(ctx.domain or fqdn)
  end

  if not cleanup then
    local host = relative_name(fqdn, zone_name)

    local response, err = lactssl.http.request({
      method = "PUT",
      url = API_URL .. "/zones/" .. zone_id .. "/dnsrecords",
      headers = {
        ["Authorization"] = lactssl.util.basic_auth("api", api_key),
        ["Accept"] = "application/json",
        ["Content-Type"] = "application/json",
      },
      json = { type = "TXT", host = host, content = challenge.value, ttl = TTL },
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if not response.ok then return fail("derak create record failed", response) end
    return true
  end

  local response, err = lactssl.http.request({
    method = "GET",
    url = API_URL .. "/zones/" .. zone_id .. "/dnsrecords",
    headers = auth_header(api_key),
    query = { dnsType = "TXT" },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("derak list records failed", response) end

  local data, decodeErr = lactssl.json.decode(response.body)
  if decodeErr then return nil, "derak records response is invalid: " .. tostring(decodeErr) end
  local hostname = relative_name(fqdn, zone_name)
  if type(data) == "table" and type(data.data) == "table" then
    for _, record in ipairs(data.data) do
      local content = tostring(record.content or "")
      local record_host = strip_dot(record.host or "")
      if record.type == "TXT" and (record_host == hostname or record_host == fqdn)
        and (content == challenge.value or content == '"' .. challenge.value .. '"') then
        local deleteResponse, deleteErr = lactssl.http.request({
          method = "DELETE",
          url = API_URL .. "/zones/" .. zone_id .. "/dnsrecords/" .. tostring(record.recordId),
          headers = auth_header(api_key),
          timeout_ms = 30000,
        })
        if deleteErr then return nil, deleteErr end
        if not deleteResponse.ok then return fail("derak delete record failed", deleteResponse) end

        local result = lactssl.json.decode(deleteResponse.body)
        if type(result) == "table" and result.success == false then
          return nil, "derak delete record failed: " .. tostring(result.error or "")
        end
        return true
      end
    end
  end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return update(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return update(ctx, true) end

return plugin
