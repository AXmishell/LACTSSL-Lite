-- lactssl-plugin-files: {"i18n.json":"fc5f1e0fed75e8c148f81b8429424581a66c6f40bd2d51ca6cc3b88437bd4582","plugin.json":"bcae476cccbd6f449a187cfad5d2e618627dd8d71662398b99b56dc7593fd2bf"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "f5xc",
  name = "F5 XC",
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
            key = "f5xc_api_token",
            label = "",
            label_key = "meta.field.api_token.label",
            secret = true,
            type = "password",
          },
          {
            key = "f5xc_tenant_name",
            label = "Tenant Name",
            type = "text",
          },
          {
            key = "f5xc_group_name",
            label = "Group Name",
            type = "text",
          },
          {
            key = "f5xc_server",
            label = "Server",
            type = "text",
          },
        },
        id = "f5xc",
        name = "F5 XC",
      },
    },
  },
}

local DEFAULT_SERVER = "console.ves.volterra.io"
local TTL = 120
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
  return nil, "f5xc: could not determine DNS zone for " .. name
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

local function client(ctx)
  local cfg = ctx.config or {}
  local token = lactssl.cfg.string(cfg, "f5xc_api_token", "")
  local tenant = lactssl.cfg.string(cfg, "f5xc_tenant_name", "")
  local group = lactssl.cfg.string(cfg, "f5xc_group_name", "")
  local server = lactssl.cfg.string(cfg, "f5xc_server", "")
  if token == "" or tenant == "" or group == "" then
    return nil, "f5xc: f5xc_api_token, f5xc_tenant_name and f5xc_group_name are required"
  end
  if server == "" then server = DEFAULT_SERVER end
  return {
    token = token,
    tenant = tenant,
    group = group,
    base = "https://" .. tenant .. "." .. server,
  }
end

local function rrset_path(c, zone, name)
  local escape = lactssl.encoding.url_path_escape
  return "/api/config/dns/namespaces/system/dns_zones/" .. escape(zone) ..
    "/rrsets/" .. escape(c.group) .. "/" .. escape(name) .. "/TXT"
end

local function call(c, method, zone, name, payload)
  local options = {
    method = method,
    url = c.base .. rrset_path(c, zone, name),
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "APIToken " .. c.token,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end

  local response, err = lactssl.http.request(options)
  if err then return nil, err end
  if response.status == 404 then return nil, nil, true end
  if not response.ok then return nil, "f5xc: " .. method .. " rrset failed: " .. describe(response) end
  local data, decode_err = decode(response)
  if decode_err then return nil, "f5xc: invalid response: " .. decode_err end
  return data or {}
end

local function rrset_body(c, zone, name, data, values, include_type)
  local rrset = {
    description = "lego",
    ttl = TTL,
    txt_record = { name = name, values = values },
  }
  if type(data) == "table" and type(data.rrset) == "table" then
    rrset.description = data.rrset.description or rrset.description
    rrset.ttl = data.rrset.ttl or rrset.ttl
  end
  local body = {
    dns_zone_name = zone,
    group_name = c.group,
    rrset = rrset,
  }
  if include_type then body.type = "TXT" end
  return body
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local c, err = client(ctx)
  if not c then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(challenge.fqdn)
  if not zone then return nil, zone_err end
  local sub = relative_name(challenge.fqdn, zone)

  local existing, get_err = call(c, "GET", zone, sub)
  if get_err then return nil, get_err end

  if type(existing) == "table" and type(existing.rrset) == "table"
    and type(existing.rrset.txt_record) == "table"
    and type(existing.rrset.txt_record.values) == "table"
    and #existing.rrset.txt_record.values > 0 then
    local values = {}
    local seen = false
    for _, value in ipairs(existing.rrset.txt_record.values) do
      if tostring(value) == challenge.value then seen = true end
      values[#values + 1] = tostring(value)
    end
    if not seen then values[#values + 1] = challenge.value end
    local ok, replace_err = call(c, "PUT", zone, sub, rrset_body(c, zone, sub, existing, values, true))
    if not ok then return nil, "f5xc: replace rrset: " .. tostring(replace_err) end
    return true
  end

  local ok, create_err = call(c, "POST", zone, sub, rrset_body(c, zone, sub, nil, { challenge.value }, false))
  if not ok then return nil, "f5xc: create rrset: " .. tostring(create_err) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local c, err = client(ctx)
  if not c then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(challenge.fqdn)
  if not zone then return nil, zone_err end
  local sub = relative_name(challenge.fqdn, zone)

  local existing, get_err = call(c, "GET", zone, sub)
  if get_err then return nil, get_err end
  if type(existing) ~= "table" then
    lactssl.log.debug("f5xc: no RR set for " .. strip_dot(challenge.fqdn))
    return true
  end

  local values = {}
  local txt = type(existing.rrset) == "table" and existing.rrset.txt_record or nil
  if type(txt) == "table" and type(txt.values) == "table" then
    for _, value in ipairs(txt.values) do
      if tostring(value) ~= challenge.value then values[#values + 1] = tostring(value) end
    end
  end

  if #values == 0 then
    local ok, del_err, missing = call(c, "DELETE", zone, sub)
    if not ok and not missing then return nil, "f5xc: delete rrset: " .. tostring(del_err) end
    return true
  end

  local ok, replace_err = call(c, "PUT", zone, sub, rrset_body(c, zone, sub, existing, values, true))
  if not ok then return nil, "f5xc: replace rrset: " .. tostring(replace_err) end
  return true
end

return plugin

