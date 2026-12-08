-- lactssl-plugin-files: {"i18n.json":"88906510010e0cff0557c447f9db97f8450c4bb4c5586f94932168f76918e633","plugin.json":"bf967e46974cdbfc097a1c527a87e4a6165beee393bb8c1253e2c8514334e2ef"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "versio",
  name = "Versio DNS",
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
            key = "versio_endpoint",
            label = "Endpoint",
            type = "text",
          },
          {
            key = "versio_username",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "versio_password",
            label = "",
            label_key = "meta.field.password.label",
            secret = true,
            type = "password",
          },
        },
        id = "versio",
        name = "Versio DNS",
      },
    },
  },
}

local DEFAULT_BASE = "https://www.versio.nl/api/v1"
local TTL = 300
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
    return nil, "versio " .. action .. " returned invalid JSON"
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

local function config_of(ctx)
  local cfg = (ctx and ctx.config) or {}
  local base = trim(lactssl.cfg.string(cfg, "versio_endpoint", ""))
  if base == "" then base = DEFAULT_BASE end
  base = (string.gsub(base, "/+$", ""))
  return {
    base = base,
    username = trim(lactssl.cfg.string(cfg, "versio_username", "")),
    password = trim(lactssl.cfg.string(cfg, "versio_password", "")),
  }
end

local function validate(config)
  if config.username == "" then return nil, "versio missing username" end
  if config.password == "" then return nil, "versio missing password" end
  return true
end

local function call(config, method, path, payload)
  local token = lactssl.encoding.base64_encode(config.username .. ":" .. config.password)
  local options = {
    method = method,
    url = config.base .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Basic " .. token,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function domain_path(zone)
  return "/domains/" .. lactssl.encoding.url_path_escape(zone)
end

local function get_domain(config, zone)
  local response, err = call(config, "GET", domain_path(zone) .. "?show_dns_records=true", nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "versio get domain failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "get domain")
  if not data then return nil, decodeErr end
  if type(data.domainInfo) ~= "table" then
    return nil, "versio get domain returned no domainInfo"
  end
  return data.domainInfo
end

local function update_domain(config, zone, records)
  local response, err = call(config, "POST", domain_path(zone) .. "/update", {
    dns_records = records,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "versio update domain failed: " .. describe(response)
  end
  return true
end

local function copy_records(info)
  local out = {}
  if type(info.dns_records) == "table" then
    for _, record in ipairs(info.dns_records) do
      if type(record) == "table" then
        local copy = {}
        for key, value in pairs(record) do copy[key] = value end
        out[#out + 1] = copy
      end
    end
  end
  return out
end

local function is_txt(record)
  return type(record) == "table" and string.upper(tostring(record.type or "")) == "TXT"
end

local function matches_value(record, value)
  local text = tostring(record.value or "")
  return text == '"' .. value .. '"' or text == value
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)

  local info, getErr = get_domain(config, zone)
  if not info then return nil, getErr end

  local records = copy_records(info)
  for _, record in ipairs(records) do
    if is_txt(record) and lower(record.name or "") == fqdn and matches_value(record, challenge.value) then
      return true
    end
  end

  records[#records + 1] = {
    type = "TXT",
    name = fqdn .. ".",
    value = '"' .. challenge.value .. '"',
    ttl = TTL,
  }
  return update_domain(config, zone, records)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)

  local info, getErr = get_domain(config, zone)
  if not info then return nil, getErr end

  local records = {}
  local removed = false
  for _, record in ipairs(copy_records(info)) do
    if is_txt(record) and lower(record.name or "") == fqdn and matches_value(record, challenge.value) then
      removed = true
    else
      records[#records + 1] = record
    end
  end

  if not removed then
    lactssl.log.debug("versio: TXT record already absent for " .. fqdn)
    return true
  end
  return update_domain(config, zone, records)
end

return plugin
