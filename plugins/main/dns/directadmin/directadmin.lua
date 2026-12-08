-- lactssl-plugin-files: {"i18n.json":"278064b30c3b5608703cf88abaf861e9e6669eee970c9b155dc2dbc4f3e82a33","plugin.json":"c26ab36650adced7c63ab4e6d732a05ead4befab381cfee7b5ccba5545d36568"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "directadmin",
  name = "DirectAdmin",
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
            key = "directadmin_zone_name",
            label = "",
            label_key = "meta.field.zone_name.label",
            type = "text",
          },
          {
            key = "directadmin_api_url",
            label = "",
            label_key = "meta.field.api_url.label",
            type = "text",
          },
          {
            key = "directadmin_username",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "directadmin_password",
            label = "",
            label_key = "meta.field.password.label",
            type = "password",
          },
        },
        id = "directadmin",
        name = "DirectAdmin",
      },
    },
  },
}

local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://dns.google/resolve",
  "https://cloudflare-dns.com/dns-query",
}
local TTL = 30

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

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do labels[#labels + 1] = label end
  return labels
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
        if owner then return owner end
      end
    end
  end
  return nil
end

local function zone_is_suffix(zone, fqdn)
  return #labels_of(zone) >= 2 and (zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone))
end

local function find_zone(fqdn)
  local owner = lookup_soa(fqdn)
  if owner and zone_is_suffix(owner, fqdn) then return owner end

  local labels = labels_of(fqdn)
  for index = 2, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    owner = lookup_soa(candidate)
    if owner and zone_is_suffix(owner, candidate) then return owner end
  end
  return nil, "could not determine zone for " .. fqdn
end

local function update(ctx, cleanup)
  local api_url = string.gsub(lactssl.util.trim(lactssl.cfg.string(ctx.config or {}, "directadmin_api_url", "")), "/+$", "")
  local username = lactssl.cfg.string(ctx.config or {}, "directadmin_username", "")
  local password = lactssl.cfg.string(ctx.config or {}, "directadmin_password", "")
  if api_url == "" then return nil, "directadmin api url is required" end
  if username == "" or password == "" then return nil, "directadmin username and password are required" end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)

  local zone = strip_dot(lactssl.cfg.string(ctx.config or {}, "directadmin_zone_name", ""))
  if zone == "" then
    local zoneErr
    zone, zoneErr = find_zone(fqdn)
    if not zone then return nil, zoneErr end
  end

  local hostname = fqdn
  if fqdn ~= zone then hostname = string.sub(fqdn, 1, #fqdn - #zone - 1) end

  local form = {
    action = cleanup and "delete" or "add",
    name = hostname,
    type = "TXT",
    value = challenge.value,
  }
  if not cleanup then form.ttl = tostring(TTL) end

  local response, err = lactssl.http.request({
    method = "POST",
    url = api_url .. "/CMD_API_DNS_CONTROL",
    headers = {
      ["Authorization"] = lactssl.util.basic_auth(username, password),
      ["Accept"] = "application/json",
    },
    query = { domain = zone, json = "yes" },
    form = form,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return fail(cleanup and "directadmin delete record failed" or "directadmin add record failed", response)
  end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return update(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return update(ctx, true) end

return plugin
