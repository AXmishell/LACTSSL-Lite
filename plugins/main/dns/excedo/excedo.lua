-- lactssl-plugin-files: {"i18n.json":"92b8fb6d2de1b3da613ef3a8cbcbb46d1816c8d47df9c9aad2c0cc69f3710089","plugin.json":"15f7deba86a648a38a540ba78b105c61cfa37a6ac15275312955d97f5efc46f5"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "excedo",
  name = "Excedo",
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
            key = "excedo_api_url",
            label = "URL",
            required = true,
            type = "text",
          },
          {
            key = "excedo_api_key",
            label = "Key",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "excedo",
        name = "Excedo",
      },
    },
  },
}

local TTL = 60
local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://dns.google/resolve",
  "https://cloudflare-dns.com/dns-query",
}

local function trim(value) return lactssl.util.trim(tostring(value or "")) end
local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end
local function lower(value) return string.lower(tostring(value or "")) end

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function suffix_ok(zone, fqdn)
  return zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone)
end

local function soa_name(data)
  for _, key in ipairs({ "Answer", "Authority" }) do
    local records = data[key]
    if type(records) == "table" then
      for _, record in ipairs(records) do
        if tonumber(record.type) == 6 and type(record.name) == "string" then
          return strip_dot(record.name)
        end
      end
    end
  end
  return nil
end

local function lookup_soa(name)
  for _, url in ipairs(DOH_URLS) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = url,
      query = { name = name, type = "SOA" },
      headers = { ["Accept"] = "application/dns-json" },
      timeout_ms = 8000,
    })
    if not err and response.ok then
      local data = lactssl.json.decode(response.body)
      if type(data) == "table" then
        local owner = soa_name(data)
        if owner and owner ~= "" then return owner end
      end
    end
  end
  return nil
end

local function find_zone(fqdn)
  local name = strip_dot(fqdn)
  local owner = lookup_soa(name)
  if owner and suffix_ok(owner, name) then return owner end
  local labels = labels_of(name)
  for index = 2, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    owner = lookup_soa(candidate)
    if owner and suffix_ok(owner, candidate) then return owner end
  end
  if #labels >= 2 then
    return table.concat(labels, ".", #labels - 1, #labels)
  end
  return nil, "excedo: could not determine DNS zone for " .. name
end

local function relative_name(fqdn, zone)
  local name = strip_dot(fqdn)
  if name == zone then return "" end
  if lactssl.util.has_suffix(name, "." .. zone) then
    return string.sub(name, 1, #name - #zone - 1)
  end
  return name
end

local function base_url(ctx)
  local base = lactssl.cfg.string(ctx.config or {}, "excedo_api_url", "")
  if base == "" then return nil, "excedo: excedo_api_url is required" end
  return (string.gsub(base, "/+$", ""))
end

local function endpoint(base, path)
  return base .. "/" .. string.gsub(path, "^/+", "")
end

local function describe(response)
  return "HTTP " .. tostring((response and response.status) or 0) .. " " ..
    lactssl.util.truncate_utf8(trim((response and response.body) or ""), 300)
end

local function decode(response)
  local body = trim((response and response.body) or "")
  if body == "" then return nil end
  local data, err = lactssl.json.decode(body)
  if err then return nil, err end
  return data
end

local function check_code(data)
  if type(data) ~= "table" then return nil, "excedo: empty response" end
  local code = tonumber(data.code)
  if code ~= 1000 and code ~= 1300 then
    return nil, "excedo: " .. tostring(data.code or "") .. ": " .. tostring(data.desc or data.description or "")
  end
  return true
end

local function login(base, api_key)
  local response, err = lactssl.http.request({
    method = "GET",
    url = endpoint(base, "/authenticate/login/"),
    headers = { ["Accept"] = "application/json", ["Authorization"] = "Bearer " .. api_key },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "excedo: login failed: " .. describe(response) end
  local data, decode_err = decode(response)
  if decode_err then return nil, "excedo: invalid login response: " .. decode_err end
  local ok, code_err = check_code(data)
  if not ok then return nil, code_err end
  local token = data.parameters and data.parameters.token or ""
  if token == "" then return nil, "excedo: login did not return a token" end
  return token
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local base, base_err = base_url(ctx)
  if not base then return nil, base_err end
  local api_key = lactssl.cfg.string(ctx.config or {}, "excedo_api_key", "")
  if api_key == "" then return nil, "excedo: excedo_api_key is required" end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(challenge.fqdn)
  if not zone then return nil, zone_err end
  local sub = relative_name(challenge.fqdn, zone)

  local token, login_err = login(base, api_key)
  if not token then return nil, login_err end

  local response, err = lactssl.http.request({
    method = "POST",
    url = endpoint(base, "/dns/addrecord/"),
    headers = { ["Accept"] = "application/json", ["Authorization"] = "Bearer " .. token },
    form = {
      domainName = zone,
      name = sub,
      type = "TXT",
      content = challenge.value,
      ttl = tostring(TTL),
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "excedo: add record failed: " .. describe(response) end
  local data, decode_err = decode(response)
  if decode_err then return nil, "excedo: invalid add response: " .. decode_err end
  local ok, code_err = check_code(data)
  if not ok then return nil, code_err end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local base, base_err = base_url(ctx)
  if not base then return nil, base_err end
  local api_key = lactssl.cfg.string(ctx.config or {}, "excedo_api_key", "")
  if api_key == "" then return nil, "excedo: excedo_api_key is required" end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(challenge.fqdn)
  if not zone then return nil, zone_err end
  local sub = relative_name(challenge.fqdn, zone)

  local token, login_err = login(base, api_key)
  if not token then return nil, login_err end

  local response, err = lactssl.http.request({
    method = "GET",
    url = endpoint(base, "/dns/getrecords/"),
    query = { domainname = zone },
    headers = { ["Accept"] = "application/json", ["Authorization"] = "Bearer " .. token },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "excedo: list records failed: " .. describe(response) end
  local data, decode_err = decode(response)
  if decode_err then return nil, "excedo: invalid records response: " .. decode_err end
  local ok, code_err = check_code(data)
  if not ok then return nil, code_err end

  local record_id = nil
  local zones = data.dns or {}
  for _, entry in pairs(zones) do
    local records = type(entry) == "table" and entry.records or {}
    for _, record in ipairs(records) do
      if lower(record.type) == "txt" and tostring(record.content or "") == challenge.value then
        local name = tostring(record.name or "")
        if name == sub or name == strip_dot(challenge.fqdn) or name == "" then
          record_id = tostring(record.recordid or record.recordID or "")
          if record_id ~= "" then break end
        end
      end
    end
    if record_id and record_id ~= "" then break end
  end

  if not record_id or record_id == "" then
    lactssl.log.debug("excedo: no matching TXT record for " .. strip_dot(challenge.fqdn))
    return true
  end

  local del, del_err = lactssl.http.multipart({
    method = "POST",
    url = endpoint(base, "/dns/deleterecord/"),
    headers = { ["Accept"] = "application/json", ["Authorization"] = "Bearer " .. token },
    fields = { domainname = zone, recordid = record_id },
    timeout_ms = 30000,
  })
  if del_err then return nil, del_err end
  if not del.ok then return nil, "excedo: delete record failed: " .. describe(del) end
  local del_data, del_decode_err = decode(del)
  if del_decode_err then return nil, "excedo: invalid delete response: " .. del_decode_err end
  if type(del_data) == "table" then
    local del_ok, del_code_err = check_code(del_data)
    if not del_ok then return nil, del_code_err end
  end
  return true
end

return plugin
