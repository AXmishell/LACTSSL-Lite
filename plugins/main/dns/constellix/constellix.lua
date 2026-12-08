-- lactssl-plugin-files: {"i18n.json":"09b9ea2e79fe24e0adb21122aec71da9ae48249a496f5714f3293b15dc593d7b","plugin.json":"50d0d7e7ac39ef284b698c86171914713dabf73ed9e7eb7edd4e149aa9b47ea6"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "constellix",
  name = "Constellix",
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
            key = "constellix_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "constellix_secret_key",
            label = "",
            label_key = "meta.field.secret_key.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "constellix",
        name = "Constellix",
      },
    },
  },
}

local base_url = "https://api.dns.constellix.com/v1"

local function trim_dot(name)
  return (string.gsub(name or "", "%.$", ""))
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

local function subdomain(fqdn, zone)
  local name = trim_dot(fqdn)
  local apex = trim_dot(zone)
  if string.lower(name) == string.lower(apex) then
    return "@"
  end
  local suffix = "." .. apex
  if string.lower(string.sub(name, -#suffix)) == string.lower(suffix) then
    return string.sub(name, 1, #name - #suffix)
  end
  return name
end

local function credentials(ctx)
  local cfg = ctx.config or {}
  local api_key = lactssl.cfg.string(cfg, "constellix_api_key", "")
  local secret_key = lactssl.cfg.string(cfg, "constellix_secret_key", "")
  if api_key == "" or secret_key == "" then
    return nil, nil, "constellix api_key and secret_key are required"
  end
  return api_key, secret_key
end

local function headers(ctx)
  local api_key, secret_key, err = credentials(ctx)
  if err then return nil, err end
  local timestamp = tostring(lactssl.time.now_milli())
  local signature = lactssl.crypto.hmac_sha1_base64(secret_key, timestamp)
  return {
    ["Accept"] = "application/json",
    ["Content-Type"] = "application/json",
    ["x-cns-security-token"] = api_key .. ":" .. signature .. ":" .. timestamp,
  }
end

local function request(ctx, method, url, payload)
  local request_headers, headerErr = headers(ctx)
  if headerErr then return nil, headerErr end
  local options = {
    method = method,
    url = url,
    headers = request_headers,
    timeout_ms = 30000,
  }
  if payload ~= nil then
    options.json = payload
  end
  return lactssl.http.request(options)
end

local function find_domain(ctx, fqdn)
  for _, candidate in ipairs(candidates(fqdn)) do
    local res, err = request(ctx, "GET", base_url .. "/domains/search?exact=" .. lactssl.encoding.url_path_escape(candidate))
    if err then return nil, err end
    if res.status == 401 or res.status == 403 then
      return nil, "constellix authentication failed (HTTP " .. tostring(res.status) .. ")"
    end
    if res.ok then
      local domains = decode(res.body)
      if type(domains) == "table" then
        for _, domain in ipairs(domains) do
          if type(domain) == "table" and type(domain.name) == "string"
            and string.lower(trim_dot(domain.name)) == string.lower(candidate) then
            return domain
          end
        end
      end
    end
  end
  return nil, "constellix: could not find domain for " .. trim_dot(fqdn)
end

local function search_records(ctx, domain_id, name)
  local res, err = request(ctx, "GET", base_url .. "/domains/" .. tostring(domain_id)
    .. "/records/txt/search?exact=" .. lactssl.encoding.url_path_escape(name))
  if err then return nil, err end
  if res.status == 404 then return {} end
  if not res.ok then
    return nil, "constellix search TXT records failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  local records = decode(res.body)
  if type(records) ~= "table" then return {} end
  return records
end

local function get_record(ctx, domain_id, record_id)
  local res, err = request(ctx, "GET", base_url .. "/domains/" .. tostring(domain_id)
    .. "/records/txt/" .. tostring(record_id))
  if err then return nil, err end
  if not res.ok then
    return nil, "constellix get TXT record failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  return decode(res.body)
end

local function value_list(record)
  if type(record) ~= "table" then return {} end
  if type(record.roundRobin) == "table" and #record.roundRobin > 0 then
    return record.roundRobin
  end
  if type(record.value) == "table" then
    return record.value
  end
  return {}
end

local function contains_value(record, value)
  local quoted = '"' .. value .. '"'
  for _, item in ipairs(value_list(record)) do
    if type(item) == "table" and (tostring(item.value or "") == quoted or tostring(item.value or "") == value) then
      return true
    end
  end
  return false
end

local function create_record(ctx, domain_id, name, value)
  local res, err = request(ctx, "POST", base_url .. "/domains/" .. tostring(domain_id) .. "/records/txt", {
    name = name,
    ttl = 60,
    roundRobin = {
      { value = '"' .. value .. '"' },
    },
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "constellix create TXT record failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  return true
end

local function update_record(ctx, domain_id, record, round_robin)
  local res, err = request(ctx, "PUT", base_url .. "/domains/" .. tostring(domain_id)
    .. "/records/txt/" .. tostring(record.id), {
    name = record.name,
    ttl = record.ttl or 60,
    roundRobin = round_robin,
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "constellix update TXT record failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  return true
end

local function delete_record(ctx, domain_id, record_id)
  local res, err = request(ctx, "DELETE", base_url .. "/domains/" .. tostring(domain_id)
    .. "/records/txt/" .. tostring(record_id))
  if err then return nil, err end
  if not res.ok then
    return nil, "constellix delete TXT record failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local domain, zoneErr = find_domain(ctx, challenge.fqdn)
  if zoneErr then return nil, zoneErr end
  local name = subdomain(challenge.fqdn, domain.name)
  local records, searchErr = search_records(ctx, domain.id, name)
  if searchErr then return nil, searchErr end
  if #records > 1 then
    return nil, "constellix: multiple TXT records found for " .. name
  end
  if #records == 1 then
    local record, getErr = get_record(ctx, domain.id, records[1].id)
    if getErr then return nil, getErr end
    if type(record) ~= "table" then
      return nil, "constellix: TXT record response is invalid"
    end
    if contains_value(record, challenge.value) then return true end
    local round_robin = {}
    for _, item in ipairs(value_list(record)) do
      round_robin[#round_robin + 1] = item
    end
    round_robin[#round_robin + 1] = { value = '"' .. challenge.value .. '"' }
    return update_record(ctx, domain.id, record, round_robin)
  end
  return create_record(ctx, domain.id, name, challenge.value)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local domain, zoneErr = find_domain(ctx, challenge.fqdn)
  if zoneErr then return nil, zoneErr end
  local name = subdomain(challenge.fqdn, domain.name)
  local records, searchErr = search_records(ctx, domain.id, name)
  if searchErr then return nil, searchErr end
  if #records > 1 then
    return nil, "constellix: multiple TXT records found for " .. name
  end
  if #records == 0 then return true end
  local record, getErr = get_record(ctx, domain.id, records[1].id)
  if getErr then return nil, getErr end
  if type(record) ~= "table" or not contains_value(record, challenge.value) then
    return true
  end
  local quoted = '"' .. challenge.value .. '"'
  local remaining = {}
  for _, item in ipairs(value_list(record)) do
    if type(item) == "table" and tostring(item.value or "") ~= quoted
      and tostring(item.value or "") ~= challenge.value then
      remaining[#remaining + 1] = item
    end
  end
  if #remaining == 0 then
    return delete_record(ctx, domain.id, record.id)
  end
  return update_record(ctx, domain.id, record, remaining)
end

return plugin
