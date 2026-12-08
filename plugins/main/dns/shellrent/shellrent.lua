-- lactssl-plugin-files: {"i18n.json":"dde0f1da7eb6919694218dfe86fe115c1851639bb7e632644f23190bad91e326","plugin.json":"83a63d7dbaafaf9e802670bafc6bc6a2b9b12d177f25fc2da779d49976cecf0b"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "shellrent",
  name = "Shellrent",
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
            key = "shellrent_username",
            label = "",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "shellrent_token",
            label = "",
            label_key = "meta.field.token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "shellrent",
        name = "Shellrent",
      },
    },
  },
}

local BASE_URL = "https://manager.shellrent.com/api2"
local TTL = 3600

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function lower(value)
  return string.lower(strip_dot(value))
end

local function describe(response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return body
end

local function credentials(ctx)
  local cfg = (ctx and ctx.config) or {}
  local username = trim(lactssl.cfg.string(cfg, "shellrent_username", ""))
  local token = trim(lactssl.cfg.string(cfg, "shellrent_token", ""))
  if username == "" then return nil, nil, "shellrent missing credentials: username" end
  if token == "" then return nil, nil, "shellrent missing credentials: token" end
  return username, token
end

local function call(ctx, method, path, payload)
  local username, token, err = credentials(ctx)
  if not username then return nil, err end

  local options = {
    method = method,
    url = BASE_URL .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = username .. "." .. token,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function decode(response, action)
  if response == nil or response.body == nil or trim(response.body) == "" then return nil end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "shellrent " .. action .. " returned invalid JSON"
  end
  return data
end

local function api_error(data)
  local code = tonumber(data and data.error or 0) or 0
  if code ~= 0 then
    return "code " .. tostring(code) .. ": " .. tostring((data and data.message) or "")
  end
  return nil
end

local function candidates(fqdn)
  local name = lower(fqdn)
  local out = {}
  local start = 1
  while true do
    local candidate = string.sub(name, start)
    if candidate == "" then break end
    out[#out + 1] = candidate
    local dot = string.find(name, ".", start, true)
    if not dot then break end
    start = dot + 1
  end
  return out
end

local function list_services(ctx)
  local response, err = call(ctx, "GET", "/purchase", nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "shellrent list services failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list services")
  if not data then return nil, decodeErr end
  local message = api_error(data)
  if message then return nil, "shellrent list services failed: " .. message end
  if type(data.data) ~= "table" then return nil, "shellrent list services returned no data" end
  return data.data
end

local function get_service_details(ctx, serviceID)
  local response, err = call(ctx, "GET",
    "/purchase/details/" .. lactssl.encoding.url_path_escape(tostring(serviceID)), nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "shellrent service details failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "service details")
  if not data then return nil, decodeErr end
  local message = api_error(data)
  if message then return nil, "shellrent service details failed: " .. message end
  if type(data.data) ~= "table" then return nil, "shellrent service details returned no data" end
  return data.data
end

local function get_domain_details(ctx, domainID)
  local response, err = call(ctx, "GET",
    "/domain/details/" .. lactssl.encoding.url_path_escape(tostring(domainID)), nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "shellrent domain details failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "domain details")
  if not data then return nil, decodeErr end
  local message = api_error(data)
  if message then return nil, "shellrent domain details failed: " .. message end
  if type(data.data) ~= "table" then return nil, "shellrent domain details returned no data" end
  return data.data
end

local function find_zone(ctx, fqdn)
  local services, err = list_services(ctx)
  if not services then return nil, err end

  local targets = candidates(fqdn)
  for _, serviceID in ipairs(services) do
    local details, detailsErr = get_service_details(ctx, serviceID)
    if details then
      local domainID = details.domain_id
      if domainID ~= nil and tostring(domainID) ~= "0" and tostring(domainID) ~= "" then
        local domain, domainErr = get_domain_details(ctx, domainID)
        if domain then
          local domainName = lower(domain.domain_name or "")
          for _, target in ipairs(targets) do
            if domainName == target then
              return {
                id = tonumber(domain.id) or domainID,
                name = domainName,
              }
            end
          end
        else
          lactssl.log.debug("shellrent: " .. tostring(domainErr))
        end
      end
    else
      lactssl.log.debug("shellrent: " .. tostring(detailsErr))
    end
  end
  return nil, "shellrent zone not found for " .. lower(fqdn)
end

local function subdomain(fqdn, zone)
  local name = lower(fqdn)
  local target = lower(zone)
  if name == target then return "" end
  local suffix = "." .. target
  if string.sub(name, -#suffix) == suffix then
    return string.sub(name, 1, #name - #suffix)
  end
  return name
end

local function list_record_ids(ctx, zoneID)
  local response, err = call(ctx, "GET",
    "/dns_record/index/" .. lactssl.encoding.url_path_escape(tostring(zoneID)), nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "shellrent list records failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list records")
  if not data then return nil, decodeErr end
  local message = api_error(data)
  if message then return nil, "shellrent list records failed: " .. message end
  if type(data.data) ~= "table" then return {} end
  return data.data
end

local function get_record(ctx, zoneID, recordID)
  local response, err = call(ctx, "GET",
    "/dns_record/details/" .. lactssl.encoding.url_path_escape(tostring(zoneID))
      .. "/" .. lactssl.encoding.url_path_escape(tostring(recordID)), nil)
  if err then return nil, err end
  if response.status == 404 then return nil end
  if not response.ok then
    return nil, "shellrent record details failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "record details")
  if not data then return nil, decodeErr end
  local message = api_error(data)
  if message then return nil, "shellrent record details failed: " .. message end
  if type(data.data) ~= "table" then return nil end
  return data.data
end

-- 仅接受以下 TTL 值。
local function round_ttl(value)
  for _, valid in ipairs({ 3600, 14400, 28800, 57600, 86400 }) do
    if value <= valid then return valid end
  end
  return 3600
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)

  local zone, zoneErr = find_zone(ctx, fqdn)
  if not zone then return nil, zoneErr end
  local name = subdomain(fqdn, zone.name)

  -- 先查同值记录，避免重试时产生重复 TXT。
  local ids, listErr = list_record_ids(ctx, zone.id)
  if not ids then return nil, listErr end
  for _, recordID in ipairs(ids) do
    local record, recordErr = get_record(ctx, zone.id, recordID)
    if record then
      if string.upper(tostring(record.type or "")) == "TXT"
        and strip_dot(tostring(record.host or "")) == name
        and tostring(record.destination or "") == challenge.value then
        return true
      end
    elseif recordErr then
      lactssl.log.debug("shellrent: " .. tostring(recordErr))
    end
  end

  local response, err = call(ctx, "POST",
    "/dns_record/store/" .. lactssl.encoding.url_path_escape(tostring(zone.id)), {
      type = "TXT",
      host = name,
      ttl = round_ttl(TTL),
      destination = challenge.value,
    })
  if err then return nil, err end
  if not response.ok then
    return nil, "shellrent create record failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "create record")
  if data then
    local message = api_error(data)
    if message then return nil, "shellrent create record failed: " .. message end
  elseif decodeErr then
    return nil, decodeErr
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)

  local zone, zoneErr = find_zone(ctx, fqdn)
  if not zone then return nil, zoneErr end
  local name = subdomain(fqdn, zone.name)

  local ids, listErr = list_record_ids(ctx, zone.id)
  if not ids then return nil, listErr end

  for _, recordID in ipairs(ids) do
    local record, recordErr = get_record(ctx, zone.id, recordID)
    if record then
      if string.upper(tostring(record.type or "")) == "TXT"
        and strip_dot(tostring(record.host or "")) == name
        and tostring(record.destination or "") == challenge.value then
        local deleted, deleteErr = call(ctx, "DELETE",
          "/dns_record/remove/" .. lactssl.encoding.url_path_escape(tostring(zone.id))
            .. "/" .. lactssl.encoding.url_path_escape(tostring(recordID)), nil)
        if deleteErr then return nil, deleteErr end
        if deleted.status ~= 404 and not deleted.ok then
          return nil, "shellrent delete record failed: " .. describe(deleted)
        end
        if deleted.ok then
          local data = decode(deleted, "delete record")
          local message = data and api_error(data)
          if message then return nil, "shellrent delete record failed: " .. message end
        end
      end
    elseif recordErr then
      lactssl.log.debug("shellrent: " .. tostring(recordErr))
    end
  end
  return true
end

return plugin
