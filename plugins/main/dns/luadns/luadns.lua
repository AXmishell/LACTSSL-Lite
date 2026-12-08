-- lactssl-plugin-files: {"i18n.json":"98fa8319ed617b7437ea5d0dc6556b490e295f76db4171544ac27b7a22a3b9ef","plugin.json":"93f801c7ba2bb6c9c943ff6fe7458a9c630f800ac56835725fbcfa1f2bf0a3b2"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "luadns",
  name = "LuaDNS",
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
            key = "luadns_api_username",
            label = "",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "luadns_api_token",
            label = "",
            label_key = "meta.field.token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "luadns",
        name = "LuaDNS",
      },
    },
  },
}

local BASE = "https://api.luadns.com"
local TTL = 300

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return string.gsub(trim(value), "%.$", "")
end

local function lower(value)
  return string.lower(strip_dot(value))
end

local function fail(prefix, response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  return nil, prefix .. ": HTTP " .. tostring(response and response.status or 0) .. " " .. body
end

local function id_str(value)
  local number = tonumber(value)
  if not number then return tostring(value or "") end
  return string.format("%.0f", number)
end

local function headers(username, token)
  return {
    ["Authorization"] = lactssl.util.basic_auth(username, token),
    ["Accept"] = "application/json",
  }
end

local function list_zones(username, token)
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE .. "/v1/zones",
    headers = headers(username, token),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("luadns list zones failed", response) end

  local zones, decodeErr = lactssl.json.decode(response.body)
  if decodeErr then return nil, "luadns zones response is invalid: " .. tostring(decodeErr) end
  if type(zones) ~= "table" then return nil, "luadns zones response is invalid" end
  return zones
end

local function find_zone(username, token, fqdn)
  local zones, err = list_zones(username, token)
  if not zones then return nil, err end

  local target = lower(fqdn)
  local matched, matchedName
  for _, zone in ipairs(zones) do
    local name = lower(zone.name or "")
    if name ~= "" and (target == name or lactssl.util.has_suffix(target, "." .. name)) then
      if not matched or #name > #matchedName then
        matched = zone
        matchedName = name
      end
    end
  end
  if not matched then
    return nil, "luadns could not find a managed zone for " .. strip_dot(fqdn)
  end
  return matched
end

local function list_records(username, token, zoneID)
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE .. "/v1/zones/" .. id_str(zoneID) .. "/records",
    headers = headers(username, token),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if response.status == 404 then return {} end
  if not response.ok then return fail("luadns list records failed", response) end

  local records, decodeErr = lactssl.json.decode(response.body)
  if decodeErr then return nil, "luadns records response is invalid: " .. tostring(decodeErr) end
  if type(records) ~= "table" then return nil, "luadns records response is invalid" end
  return records
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = ctx.config or {}
  local username = lactssl.cfg.string(config, "luadns_api_username", "")
  local token = lactssl.cfg.string(config, "luadns_api_token", "")
  if username == "" or token == "" then
    return nil, "luadns api_username and api_token are required"
  end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(username, token, fqdn)
  if not zone then return nil, zoneErr end

  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE .. "/v1/zones/" .. id_str(zone.id) .. "/records",
    headers = headers(username, token),
    json = {
      name = challenge.fqdn,
      type = "TXT",
      content = challenge.value,
      ttl = TTL,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("luadns create record failed", response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = ctx.config or {}
  local username = lactssl.cfg.string(config, "luadns_api_username", "")
  local token = lactssl.cfg.string(config, "luadns_api_token", "")
  if username == "" or token == "" then
    return nil, "luadns api_username and api_token are required"
  end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(username, token, fqdn)
  if not zone then return nil, zoneErr end

  local records, err = list_records(username, token, zone.id)
  if not records then return nil, err end

  local quoted = '"' .. challenge.value .. '"'
  for _, record in ipairs(records) do
    if record.type == "TXT" and strip_dot(record.name or "") == fqdn
      and (record.content == challenge.value or record.content == quoted) then
      local recordZone = record.zone_id or zone.id
      local response, deleteErr = lactssl.http.request({
        method = "DELETE",
        url = BASE .. "/v1/zones/" .. id_str(recordZone) .. "/records/" .. id_str(record.id),
        headers = headers(username, token),
        timeout_ms = 30000,
      })
      if deleteErr then return nil, deleteErr end
      if not response.ok and response.status ~= 404 then
        return fail("luadns delete record failed", response)
      end
      return true
    end
  end

  lactssl.log.debug("luadns: no matching TXT record for " .. fqdn)
  return true
end

return plugin
