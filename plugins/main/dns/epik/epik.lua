-- lactssl-plugin-files: {"i18n.json":"5c4c94a86d70d5221820b77087ca09ab550afe39097c759fba0a4fac2dde4d60","plugin.json":"11407ddda6d06b1df1940ef0637cfec5f25493dd0afad8940d2320fc346e9639"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "epik",
  name = "Epik",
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
            key = "epik_signature",
            label = "Epik Signature",
            required = true,
            type = "text",
          },
        },
        id = "epik",
        name = "Epik",
      },
    },
  },
}

local BASE = "https://usersapiv2.epik.com/v2"
local TTL = 3600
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
  for _, endpoint in ipairs(DOH_URLS) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = endpoint,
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
  return nil, "epik: could not determine DNS zone for " .. name
end

local function relative_name(fqdn, zone)
  local name = strip_dot(fqdn)
  if name == zone then return "@" end
  if lactssl.util.has_suffix(name, "." .. zone) then
    return string.sub(name, 1, #name - #zone - 1)
  end
  return name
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

local function endpoint(zone) return BASE .. "/domains/" .. lactssl.encoding.url_path_escape(zone) .. "/records" end

local function credentials(ctx)
  local signature = lactssl.cfg.string(ctx.config or {}, "epik_signature", "")
  if signature == "" then return nil, "epik: epik_signature is required" end
  return signature
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local signature, err = credentials(ctx)
  if not signature then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(challenge.fqdn)
  if not zone then return nil, zone_err end
  local sub = relative_name(challenge.fqdn, zone)

  local response, http_err = lactssl.http.request({
    method = "POST",
    url = endpoint(zone),
    query = { SIGNATURE = signature },
    headers = { ["Accept"] = "application/json" },
    json = {
      create_host_records_payload = {
        HOST = sub,
        TYPE = "TXT",
        DATA = challenge.value,
        TTL = TTL,
      },
    },
    timeout_ms = 30000,
  })
  if http_err then return nil, http_err end
  if not response.ok then return nil, "epik: create record failed: " .. describe(response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local signature, err = credentials(ctx)
  if not signature then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(challenge.fqdn)
  if not zone then return nil, zone_err end
  local sub = relative_name(challenge.fqdn, zone)

  local response, http_err = lactssl.http.request({
    method = "GET",
    url = endpoint(zone),
    query = { SIGNATURE = signature },
    headers = { ["Accept"] = "application/json" },
    timeout_ms = 30000,
  })
  if http_err then return nil, http_err end
  if not response.ok then return nil, "epik: list records failed: " .. describe(response) end

  local data, decode_err = decode(response)
  if decode_err then return nil, "epik: invalid response: " .. decode_err end
  local records = data and data.data and data.data.records or {}

  local deleted = 0
  for _, record in ipairs(records) do
    if lower(record.type) == "txt" and tostring(record.data or "") == challenge.value
      and tostring(record.name or "") == sub and record.id ~= nil then
      local del, del_err = lactssl.http.request({
        method = "DELETE",
        url = endpoint(zone),
        query = { SIGNATURE = signature, ID = tostring(record.id) },
        headers = { ["Accept"] = "application/json" },
        timeout_ms = 30000,
      })
      if del_err then return nil, del_err end
      if not del.ok and del.status ~= 404 then
        return nil, "epik: delete record failed: " .. describe(del)
      end
      deleted = deleted + 1
    end
  end
  if deleted == 0 then
    lactssl.log.debug("epik: no matching TXT record for " .. strip_dot(challenge.fqdn))
  end
  return true
end

return plugin
