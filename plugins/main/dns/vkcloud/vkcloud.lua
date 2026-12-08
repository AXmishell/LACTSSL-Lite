-- lactssl-plugin-files: {"i18n.json":"c9cb14294a1f22b5a77e9f11f2c2ae631238a06712c5ea2ac3f92d18116fd34d","plugin.json":"af7bce49a22bac949ea6f6d1df3fe5ae6e376f2c4a6ae95228569687ad352f4b"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "vkcloud",
  name = "VK Cloud",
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
            key = "vk_cloud_project_id",
            label = "Project ID",
            type = "text",
          },
          {
            key = "vk_cloud_username",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "vk_cloud_password",
            label = "",
            label_key = "meta.field.password.label",
            secret = true,
            type = "password",
          },
          {
            key = "vk_cloud_identity_endpoint",
            label = "Identity Endpoint",
            type = "text",
          },
          {
            key = "vk_cloud_domain_name",
            label = "Domain Name",
            type = "text",
          },
          {
            key = "vk_cloud_dns_endpoint",
            label = "DNS Endpoint",
            type = "text",
          },
        },
        id = "vkcloud",
        name = "VK Cloud",
      },
    },
  },
}

local DEFAULT_IDENTITY = "https://infra.mail.ru/identity/v3/"
local DEFAULT_DNS = "https://mcs.mail.ru/public-dns/v2/dns"
local DEFAULT_DOMAIN = "users"
local TTL = 60
local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://cloudflare-dns.com/dns-query",
}
local SECOND_LEVEL = {
  ["co.uk"] = true, ["org.uk"] = true, ["me.uk"] = true,
  ["com.au"] = true, ["net.au"] = true, ["org.au"] = true,
  ["co.jp"] = true, ["co.nz"] = true, ["co.za"] = true,
  ["com.cn"] = true, ["net.cn"] = true, ["org.cn"] = true,
  ["com.hk"] = true, ["com.tw"] = true, ["co.kr"] = true,
  ["com.sg"] = true, ["com.br"] = true, ["com.mx"] = true,
}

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

local function decode(response, action)
  if response == nil or response.body == nil or trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "vkcloud " .. action .. " returned invalid JSON"
  end
  return data
end

local function labels_of(name)
  local labels = {}
  for label in string.gmatch(name, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function soa_name(data)
  for _, key in ipairs({ "Answer", "Authority" }) do
    local records = data[key]
    if type(records) == "table" then
      for _, record in ipairs(records) do
        if tonumber(record.type or 0) == 6 and record.name then
          local owner = lower(record.name)
          if owner ~= "" then return owner end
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
      local data = lactssl.json.decode(response.body or "")
      if type(data) == "table" then
        local owner = soa_name(data)
        if owner then return owner end
      end
    end
  end
  return nil
end

local function zone_is_suffix(zone, fqdn)
  return zone ~= "" and (zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone))
end

local function guessed_zone(fqdn)
  local labels = labels_of(lower(fqdn))
  if #labels <= 2 then return table.concat(labels, ".") end
  local last_two = labels[#labels - 1] .. "." .. labels[#labels]
  if SECOND_LEVEL[last_two] and #labels >= 3 then
    return labels[#labels - 2] .. "." .. last_two
  end
  return last_two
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
  return guessed_zone(fqdn)
end

local function subdomain_of(fqdn, zone)
  local suffix = "." .. zone
  if lactssl.util.has_suffix(fqdn, suffix) then
    return string.sub(fqdn, 1, #fqdn - #suffix)
  end
  return fqdn
end

local function config_of(ctx)
  local cfg = (ctx and ctx.config) or {}
  local identity = trim(lactssl.cfg.string(cfg, "vk_cloud_identity_endpoint", ""))
  if identity == "" then identity = DEFAULT_IDENTITY end
  identity = (string.gsub(identity, "/+$", ""))

  local dns = trim(lactssl.cfg.string(cfg, "vk_cloud_dns_endpoint", ""))
  if dns == "" then dns = DEFAULT_DNS end
  dns = (string.gsub(dns, "/+$", ""))

  local domain_name = trim(lactssl.cfg.string(cfg, "vk_cloud_domain_name", ""))
  if domain_name == "" then domain_name = DEFAULT_DOMAIN end

  return {
    identity = identity,
    dns = dns,
    domain_name = domain_name,
    project_id = trim(lactssl.cfg.string(cfg, "vk_cloud_project_id", "")),
    username = trim(lactssl.cfg.string(cfg, "vk_cloud_username", "")),
    password = trim(lactssl.cfg.string(cfg, "vk_cloud_password", "")),
  }
end

local function validate(config)
  if config.project_id == "" then return nil, "vkcloud missing project ID" end
  if config.username == "" then return nil, "vkcloud missing username" end
  if config.password == "" then return nil, "vkcloud missing password" end
  if config.identity == "" then return nil, "vkcloud missing identity endpoint" end
  if config.domain_name == "" then return nil, "vkcloud missing domain name" end
  if config.dns == "" then return nil, "vkcloud missing DNS endpoint" end
  return true
end

local function authorize(config)
  local response, err = lactssl.http.request({
    method = "POST",
    url = config.identity .. "/auth/tokens",
    headers = { ["Accept"] = "application/json" },
    json = {
      auth = {
        identity = {
          methods = { "password" },
          password = {
            user = {
              name = config.username,
              password = config.password,
              domain = { name = config.domain_name },
            },
          },
        },
        scope = {
          project = { id = config.project_id },
        },
      },
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "vkcloud authorize failed: " .. describe(response)
  end
  local token = response.headers and response.headers["x-subject-token"] or nil
  if token == nil or trim(token) == "" then
    return nil, "vkcloud authorize returned no X-Subject-Token"
  end
  return trim(token)
end

local function call(config, token, method, path, payload)
  local options = {
    method = method,
    url = config.dns .. path,
    headers = {
      ["Accept"] = "application/json",
      ["X-Auth-Token"] = token,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function list_zones(config, token)
  local response, err = call(config, token, "GET", "/", nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "vkcloud list zones failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list zones")
  local list = data
  if type(data) == "table" and type(data.data) == "table" then list = data.data end
  if type(list) ~= "table" then return {} end
  return list
end

local function find_remote_zone(config, token, zone_name)
  local zones, err = list_zones(config, token)
  if not zones then return nil, err end
  for _, zone in ipairs(zones) do
    if type(zone) == "table" and lower(zone.zone or "") == zone_name then
      if zone.uuid ~= nil and trim(zone.uuid) ~= "" then return zone end
    end
  end
  return nil, "vkcloud zone not found: " .. zone_name
end

local function list_txt_records(config, token, zone_uuid)
  local response, err = call(config, token, "GET",
    "/" .. lactssl.encoding.url_path_escape(zone_uuid) .. "/txt/", nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "vkcloud list TXT records failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list TXT records")
  local list = data
  if type(data) == "table" and type(data.data) == "table" then list = data.data end
  if type(list) ~= "table" then return {} end
  return list
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone_name = find_zone(fqdn)
  local subdomain = subdomain_of(fqdn, zone_name)

  local token, authErr = authorize(config)
  if not token then return nil, authErr end

  local zone, zoneErr = find_remote_zone(config, token, zone_name)
  if not zone then return nil, zoneErr end
  local zone_uuid = tostring(zone.uuid)

  local records, listErr = list_txt_records(config, token, zone_uuid)
  if not records then return nil, listErr end
  for _, record in ipairs(records) do
    if type(record) == "table"
      and tostring(record.name or "") == subdomain
      and tostring(record.content or "") == challenge.value then
      return true
    end
  end

  local response, err = call(config, token, "POST",
    "/" .. lactssl.encoding.url_path_escape(zone_uuid) .. "/txt/", {
      name = subdomain,
      content = challenge.value,
      ttl = TTL,
    })
  if err then return nil, err end
  if not response.ok then
    return nil, "vkcloud create TXT record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone_name = find_zone(fqdn)
  local subdomain = subdomain_of(fqdn, zone_name)

  local token, authErr = authorize(config)
  if not token then return nil, authErr end

  local zone, zoneErr = find_remote_zone(config, token, zone_name)
  if not zone then
    if string.find(zoneErr or "", "zone not found", 1, true) then return true end
    return nil, zoneErr
  end
  local zone_uuid = tostring(zone.uuid)

  local records, listErr = list_txt_records(config, token, zone_uuid)
  if not records then return nil, listErr end

  for _, record in ipairs(records) do
    if type(record) == "table"
      and tostring(record.name or "") == subdomain
      and tostring(record.content or "") == challenge.value
      and record.uuid ~= nil then
      local response, err = call(config, token, "DELETE",
        "/" .. lactssl.encoding.url_path_escape(zone_uuid)
          .. "/txt/" .. lactssl.encoding.url_path_escape(tostring(record.uuid)), nil)
      if err then return nil, err end
      if response.status ~= 404 and not response.ok then
        return nil, "vkcloud delete TXT record failed: " .. describe(response)
      end
    end
  end
  return true
end

return plugin
