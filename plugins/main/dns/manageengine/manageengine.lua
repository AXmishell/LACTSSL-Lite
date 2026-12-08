-- lactssl-plugin-files: {"i18n.json":"1b8bf1a4ce164952614c58f4692bba8da782376ddc6474ddf04c4b5304119f75","plugin.json":"d8cffd872f615db45aa08ecb74f57e80dc8b470510187c4359e2b8ef168e990f"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "manageengine",
  name = "ManageEngine CloudDNS",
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
            key = "manageengine_client_id",
            label = "ID",
            required = true,
            type = "text",
          },
          {
            key = "manageengine_client_secret",
            label = "",
            label_key = "meta.field.api_secret.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "manageengine",
        name = "ManageEngine CloudDNS",
      },
    },
  },
}

local AUTH_URL = "https://clouddns.manageengine.com/oauth2/token/"
local BASE = "https://clouddns.manageengine.com/v1"
local TTL = 120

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

local function get_token(config)
  local clientID = lactssl.cfg.string(config, "manageengine_client_id", "")
  local clientSecret = lactssl.cfg.string(config, "manageengine_client_secret", "")
  if clientID == "" or clientSecret == "" then
    return nil, "manageengine client_id and client_secret are required"
  end

  local response, err = lactssl.http.request({
    method = "POST",
    url = AUTH_URL,
    headers = {
      ["Authorization"] = lactssl.util.basic_auth(clientID, clientSecret),
      ["Accept"] = "application/json",
    },
    form = { grant_type = "client_credentials" },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("manageengine token request failed", response) end

  local data, decodeErr = lactssl.json.decode(response.body)
  if decodeErr or type(data) ~= "table" or type(data.access_token) ~= "string"
    or data.access_token == "" then
    return nil, "manageengine token response did not contain access_token"
  end
  return data.access_token
end

local function api(token, method, path, payload)
  local options = {
    method = method,
    url = BASE .. path,
    headers = {
      ["Authorization"] = "Bearer " .. token,
      ["Accept"] = "application/json",
    },
    timeout_ms = 30000,
  }
  if payload then
    options.form = { config = lactssl.json.encode(payload) }
  end

  local response, err = lactssl.http.request(options)
  if err then return nil, err end
  if not response.ok then return fail("manageengine " .. method .. " " .. path .. " failed", response) end

  if trim(response.body or "") == "" then return nil end
  local data, decodeErr = lactssl.json.decode(response.body)
  if decodeErr then return nil, "manageengine response is invalid: " .. tostring(decodeErr) end
  return data
end

local function list_zones(token)
  local zones, err = api(token, "GET", "/dns/domain")
  if not zones then return nil, err end
  if type(zones) ~= "table" then return nil, "manageengine zones response is invalid" end
  return zones
end

local function find_zone(token, fqdn)
  local zones, err = list_zones(token)
  if not zones then return nil, err end

  local target = lower(fqdn)
  local matched, matchedName
  for _, zone in ipairs(zones) do
    local name = lower(zone.zone_name or "")
    if name ~= "" and (target == name or lactssl.util.has_suffix(target, "." .. name)) then
      if not matched or #name > #matchedName then
        matched = zone
        matchedName = name
      end
    end
  end
  if not matched then
    return nil, "manageengine could not find a zone for " .. strip_dot(fqdn)
  end
  return matched
end

local function list_records(token, zoneID)
  local records, err = api(token, "GET", "/dns/domain/" .. id_str(zoneID) .. "/records/SPF_TXT")
  if not records then return nil, err end
  if type(records) ~= "table" then return nil, "manageengine records response is invalid" end
  return records
end

local function find_record(records, fqdn)
  local target = lower(fqdn)
  for _, record in ipairs(records) do
    if lower(record.domain_name or "") == target
      and string.lower(trim(record.record_type or "")) == "txt" then
      return record
    end
  end
  return nil
end

local function contains_value(entry, value)
  if type(entry.value) ~= "table" then return false end
  for _, item in ipairs(entry.value) do
    if item == value then return true end
  end
  return false
end

local function update_values(record, values)
  return {
    zone_id = record.zone_id,
    spf_txt_domain_id = record.spf_txt_domain_id,
    domain_name = record.domain_name,
    domain_ttl = TTL,
    record_type = "TXT",
    records = {
      {
        value = values,
        domain_id = record.spf_txt_domain_id,
      },
    },
  }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local token, tokenErr = get_token(ctx.config or {})
  if not token then return nil, tokenErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(token, fqdn)
  if not zone then return nil, zoneErr end

  local records, err = list_records(token, zone.zone_id)
  if not records then return nil, err end

  local record = find_record(records, fqdn)
  if record then
    local entry = type(record.records) == "table" and record.records[1] or nil
    if entry and contains_value(entry, challenge.value) then
      return true
    end

    local values = {}
    if entry and type(entry.value) == "table" then
      for _, item in ipairs(entry.value) do values[#values + 1] = item end
    end
    values[#values + 1] = challenge.value

    local data, updateErr = api(token, "PUT",
      "/dns/domain/" .. id_str(record.zone_id or zone.zone_id)
        .. "/records/SPF_TXT/" .. id_str(record.spf_txt_domain_id) .. "/",
      { update_values(record, values) })
    if not data and updateErr then return nil, updateErr end
    return true
  end

  local data, createErr = api(token, "POST",
    "/dns/domain/" .. id_str(zone.zone_id) .. "/records/SPF_TXT/", {
      {
        zone_id = zone.zone_id,
        domain_name = challenge.fqdn,
        domain_ttl = TTL,
        record_type = "TXT",
        records = { { value = { challenge.value } } },
      },
    })
  if not data and createErr then return nil, createErr end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local token, tokenErr = get_token(ctx.config or {})
  if not token then return nil, tokenErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(token, fqdn)
  if not zone then return nil, zoneErr end

  local records, err = list_records(token, zone.zone_id)
  if not records then return nil, err end

  local record = find_record(records, fqdn)
  if not record then
    lactssl.log.debug("manageengine: no TXT record for " .. fqdn)
    return true
  end

  local entry
  if type(record.records) == "table" then
    for _, item in ipairs(record.records) do
      if contains_value(item, challenge.value) then
        entry = item
        break
      end
    end
  end

  if not entry then
    lactssl.log.debug("manageengine: challenge value already absent for " .. fqdn)
    return true
  end

  local values = {}
  for _, item in ipairs(entry.value) do
    if item ~= challenge.value then values[#values + 1] = item end
  end

  local path = "/dns/domain/" .. id_str(record.zone_id or zone.zone_id)
    .. "/records/SPF_TXT/" .. id_str(record.spf_txt_domain_id)

  if #values == 0 then
    local data, deleteErr = api(token, "DELETE", path)
    if not data and deleteErr then
      if string.find(tostring(deleteErr), "HTTP 404", 1, true) then return true end
      return nil, deleteErr
    end
    return true
  end

  local data, updateErr = api(token, "PUT", path .. "/", { update_values(record, values) })
  if not data and updateErr then
    if string.find(tostring(updateErr), "HTTP 404", 1, true) then return true end
    return nil, updateErr
  end
  return true
end

return plugin
