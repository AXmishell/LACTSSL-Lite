-- lactssl-plugin-files: {"i18n.json":"490e043563d4dda071c12a2022250d5b63e8e934696318e22e10dee5bf250994","plugin.json":"f80793fec9d1f321b7030c472705d5dd8a02e99a0c0eac332388c394a79fe5e7"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "gandiv5",
  name = "Gandi LiveDNS (v5)",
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
            key = "personal_access_token",
            label = "",
            label_key = "meta.field.personal_access_token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "gandiv5",
        name = "Gandi LiveDNS (v5)",
      },
    },
  },
}

local BASE = "https://api.gandi.net/v5/livedns"
local TTL = 300
local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://dns.google/resolve",
  "https://cloudflare-dns.com/dns-query",
}

local function trim(value) return lactssl.util.trim(tostring(value or "")) end
local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end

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
  return nil, "gandiv5: could not determine DNS zone for " .. name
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

local function credentials(ctx)
  local cfg = ctx.config or {}
  local pat = lactssl.cfg.string(cfg, "personal_access_token", "")
  local api_key = lactssl.cfg.string(cfg, "api_key", "")
  if pat ~= "" then return { header = "Bearer " .. pat } end
  if api_key ~= "" then return { header = "Apikey " .. api_key } end
  return nil, "gandiv5: personal_access_token is required"
end

local function record_url(zone, name)
  local escape = lactssl.encoding.url_path_escape
  return BASE .. "/domains/" .. escape(zone) .. "/records/" .. escape(name) .. "/TXT"
end

-- 返回 rrset_ttl 与 rrset_values；记录不存在时返回 nil。
local function get_record(auth, zone, name)
  local response, err = lactssl.http.request({
    method = "GET",
    url = record_url(zone, name),
    headers = { ["Accept"] = "application/json", ["Authorization"] = auth.header },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if response.status == 404 then return nil end
  if not response.ok then return nil, "gandiv5: get record failed: " .. describe(response) end
  local data, decode_err = decode(response)
  if decode_err then return nil, "gandiv5: invalid record response: " .. decode_err end
  if type(data) ~= "table" then return nil end
  local values = {}
  if type(data.rrset_values) == "table" then
    for _, value in ipairs(data.rrset_values) do values[#values + 1] = tostring(value) end
  end
  return { ttl = tonumber(data.rrset_ttl) or TTL, values = values }
end

local function put_record(auth, zone, name, ttl, values)
  local response, err = lactssl.http.request({
    method = "PUT",
    url = record_url(zone, name),
    headers = { ["Accept"] = "application/json", ["Authorization"] = auth.header },
    json = { rrset_ttl = ttl, rrset_values = values },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "gandiv5: save record failed: " .. describe(response) end
  return true
end

local function delete_record(auth, zone, name)
  local response, err = lactssl.http.request({
    method = "DELETE",
    url = record_url(zone, name),
    headers = { ["Accept"] = "application/json", ["Authorization"] = auth.header },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok and response.status ~= 404 then
    return nil, "gandiv5: delete record failed: " .. describe(response)
  end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local auth, err = credentials(ctx)
  if not auth then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(challenge.fqdn)
  if not zone then return nil, zone_err end
  local sub = relative_name(challenge.fqdn, zone)

  local existing, get_err = get_record(auth, zone, sub)
  if get_err then return nil, get_err end

  local values = {}
  local seen = false
  if existing then
    for _, value in ipairs(existing.values) do
      if value == challenge.value then seen = true end
      values[#values + 1] = value
    end
  end
  if not seen then values[#values + 1] = challenge.value end

  local ttl = TTL
  if existing and existing.ttl and existing.ttl >= TTL then ttl = existing.ttl end

  local ok, put_err = put_record(auth, zone, sub, ttl, values)
  if not ok then return nil, put_err end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local auth, err = credentials(ctx)
  if not auth then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(challenge.fqdn)
  if not zone then return nil, zone_err end
  local sub = relative_name(challenge.fqdn, zone)

  local existing, get_err = get_record(auth, zone, sub)
  if get_err then return nil, get_err end

  if not existing then
    lactssl.log.debug("gandiv5: no TXT record for " .. strip_dot(challenge.fqdn))
    return true
  end

  local values = {}
  local removed = false
  for _, value in ipairs(existing.values) do
    if value == challenge.value then
      removed = true
    else
      values[#values + 1] = value
    end
  end

  if not removed then
    lactssl.log.debug("gandiv5: no matching TXT value for " .. strip_dot(challenge.fqdn))
    return true
  end

  if #values == 0 then
    return delete_record(auth, zone, sub)
  end
  return put_record(auth, zone, sub, existing.ttl or TTL, values)
end

return plugin
