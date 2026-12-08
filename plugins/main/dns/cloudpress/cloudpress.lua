-- lactssl-plugin-files: {"i18n.json":"e3cde5edeaab3b0a5957f6c356a90ccabb3a504550fec9237700fa829fe186cc","plugin.json":"f381ce11244373b9a086368e36dbb4d7817099d85e47e36016c4238f06400a8f"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "cloudpress",
  name = "CloudPress",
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
            key = "cloudpress_api_key",
            label = "API key",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "cloudpress_base_url",
            label = "API URL",
            type = "text",
          },
          {
            key = "cloudpress_paccount_id",
            label = "Account ID",
            type = "text",
          },
        },
        id = "cloudpress",
        name = "CloudPress",
      },
    },
  },
}

local function trim_dot(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function trim_slash(value)
  return (string.gsub(value or "", "/+$", ""))
end

local function truncate(text)
  text = lactssl.util.trim(text or "")
  if #text > 300 then
    return string.sub(text, 1, 300) .. "..."
  end
  return text
end

local function decode(body)
  if not body or lactssl.util.trim(body) == "" then
    return nil
  end
  return lactssl.json.decode(body)
end

local function candidates(fqdn)
  local domain = trim_dot(fqdn)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do
    labels[#labels + 1] = label
  end
  local out = {}
  if #labels >= 2 then
    for index = 1, #labels - 1 do
      if string.sub(labels[index], 1, 1) ~= "_" then
        local suffix = {}
        for position = index, #labels do
          suffix[#suffix + 1] = labels[position]
        end
        out[#out + 1] = lactssl.util.join(suffix, ".")
      end
    end
  end
  return out
end

local function settings(ctx)
  local cfg = ctx.config or {}
  local api_key = lactssl.cfg.string(cfg, "cloudpress_api_key", "")
  local base_url = trim_slash(lactssl.cfg.string(cfg, "cloudpress_base_url", ""))
  local account_id = lactssl.cfg.string(cfg, "cloudpress_paccount_id", "")
  if api_key == "" then
    return nil, "cloudpress api_key is required"
  end
  if base_url == "" then
    return nil, "cloudpress base_url is required"
  end
  return {
    api_key = api_key,
    base_url = base_url,
    account_id = account_id,
  }
end

local function headers(config)
  local result = {
    ["Accept"] = "application/json",
    ["Authorization"] = "Bearer " .. config.api_key,
  }
  if config.account_id ~= "" then
    result["X-Auth-Account"] = config.account_id
  end
  return result
end

local function list_zones(config)
  local zones = {}
  for page = 1, 20 do
    local res, err = lactssl.http.request({
      method = "GET",
      url = config.base_url .. "/api/dns_zones",
      query = { page = tostring(page), per_page = "100" },
      headers = headers(config),
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if not res.ok then
      return nil, "cloudpress list zones failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
    end
    local payload = decode(res.body)
    local batch = type(payload) == "table" and payload.dns_zones or nil
    if type(batch) ~= "table" then break end
    for _, zone in ipairs(batch) do
      zones[#zones + 1] = zone
    end
    if #batch < 100 then break end
  end
  return zones
end

local function find_zone(config, fqdn)
  local zones, err = list_zones(config)
  if err then return nil, err end
  for _, candidate in ipairs(candidates(fqdn)) do
    for _, zone in ipairs(zones) do
      if type(zone) == "table" and type(zone.name) == "string"
        and string.lower(trim_dot(zone.name)) == string.lower(candidate) then
        return zone
      end
    end
  end
  return nil, "cloudpress: could not find zone for " .. trim_dot(fqdn)
end

local function list_records(config, zone_id)
  local res, err = lactssl.http.request({
    method = "GET",
    url = config.base_url .. "/api/dns_zones/" .. lactssl.encoding.url_path_escape(zone_id) .. "/records",
    headers = headers(config),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "cloudpress list records failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  local payload = decode(res.body)
  local records = type(payload) == "table" and payload.dns_records or nil
  if type(records) ~= "table" then return {} end
  return records
end

local function create_record(config, zone_id, fqdn, value)
  local res, err = lactssl.http.request({
    method = "POST",
    url = config.base_url .. "/api/dns_zones/" .. lactssl.encoding.url_path_escape(zone_id) .. "/records",
    headers = headers(config),
    json = {
      dns_record = {
        record_type = 3,
        name = trim_dot(fqdn),
        value = value,
        ttl = 120,
        comment = "Created by LACTSSL-Lite",
      },
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "cloudpress create record failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  return true
end

local function delete_record(config, zone_id, record_id)
  local res, err = lactssl.http.request({
    method = "DELETE",
    url = config.base_url .. "/api/dns_zones/" .. lactssl.encoding.url_path_escape(zone_id)
      .. "/records/" .. lactssl.encoding.url_path_escape(record_id),
    headers = headers(config),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "cloudpress delete record failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  return true
end

local function matching_records(records, fqdn, value)
  local out = {}
  for _, record in ipairs(records) do
    if type(record) == "table"
      and tonumber(record.record_type) == 3
      and string.lower(trim_dot(record.name)) == string.lower(trim_dot(fqdn))
      and tostring(record.value or "") == value then
      out[#out + 1] = record
    end
  end
  return out
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config, configErr = settings(ctx)
  if configErr then return nil, configErr end
  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(config, challenge.fqdn)
  if zoneErr then return nil, zoneErr end
  local records, listErr = list_records(config, zone.id)
  if listErr then return nil, listErr end
  if #matching_records(records, challenge.fqdn, challenge.value) > 0 then
    return true
  end
  return create_record(config, zone.id, challenge.fqdn, challenge.value)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config, configErr = settings(ctx)
  if configErr then return nil, configErr end
  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(config, challenge.fqdn)
  if zoneErr then return nil, zoneErr end
  local records, listErr = list_records(config, zone.id)
  if listErr then return nil, listErr end
  for _, record in ipairs(matching_records(records, challenge.fqdn, challenge.value)) do
    local ok, deleteErr = delete_record(config, zone.id, record.id)
    if not ok then return nil, deleteErr end
  end
  return true
end

return plugin
