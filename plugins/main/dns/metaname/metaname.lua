-- lactssl-plugin-files: {"i18n.json":"e4042bc34750b16cdaf6deab248209e7da8c09d9a0470e08a4f01c80b6636f55","plugin.json":"5f247ab86b2fc4a6e38acfdf98b0905013ac21f7e9747b672eff29d6b31f5abf"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "metaname",
  name = "Metaname",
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
            key = "metaname_account_reference",
            label = "Account Reference",
            required = true,
            type = "text",
          },
          {
            key = "metaname_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "metaname",
        name = "Metaname",
      },
    },
  },
}

local HOST = "https://metaname.net/api/1.1"
local TTL = 120

local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://dns.google/resolve",
  "https://cloudflare-dns.com/dns-query",
}

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return string.gsub(trim(value), "%.$", "")
end

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function fail(prefix, response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  return nil, prefix .. ": HTTP " .. tostring(response and response.status or 0) .. " " .. body
end

local function rpc(method, params)
  local response, err = lactssl.http.request({
    method = "POST",
    url = HOST,
    headers = { ["Accept"] = "application/json" },
    json = {
      jsonrpc = "2.0",
      id = 1,
      method = method,
      params = params,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("metaname " .. method .. " failed", response) end

  local data, decodeErr = lactssl.json.decode(response.body)
  if decodeErr or type(data) ~= "table" then
    return nil, "metaname " .. method .. " response is invalid: " .. tostring(decodeErr)
  end
  if type(data.error) == "table" then
    return nil, "metaname " .. method .. " failed: "
      .. tostring(data.error.message or data.error.code or "unknown error")
  end
  return data.result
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

local function find_zone(fqdn)
  local owner = lookup_soa(fqdn)
  if owner and (owner == fqdn or lactssl.util.has_suffix(fqdn, "." .. owner)) then return owner end

  local labels = labels_of(fqdn)
  for index = 2, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    owner = lookup_soa(candidate)
    if owner and (owner == candidate or lactssl.util.has_suffix(candidate, "." .. owner)) then
      return owner
    end
  end
  return nil, "could not determine zone for " .. fqdn
end

local function relative_name(fqdn, zone)
  if fqdn == zone then return "@" end
  return string.sub(fqdn, 1, #fqdn - #zone - 1)
end

local function credentials(config)
  local account = lactssl.cfg.string(config, "metaname_account_reference", "")
  local key = lactssl.cfg.string(config, "metaname_api_key", "")
  if account == "" or key == "" then
    return nil, nil, "metaname account_reference and api_key are required"
  end
  return account, key
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local account, key, configErr = credentials(ctx.config or {})
  if not account then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(fqdn)
  if not zone then return nil, zoneErr end

  local result, err = rpc("create_dns_record", {
    account,
    key,
    zone,
    {
      name = relative_name(fqdn, zone),
      type = "TXT",
      ttl = TTL,
      data = challenge.value,
    },
  })
  if result == nil and err then return nil, err end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local account, key, configErr = credentials(ctx.config or {})
  if not account then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(fqdn)
  if not zone then return nil, zoneErr end

  local records, err = rpc("dns_zone", { account, key, zone })
  if records == nil then return nil, err or "metaname dns_zone returned no data" end
  if type(records) ~= "table" then return nil, "metaname dns_zone response is invalid" end

  local sub = relative_name(fqdn, zone)
  local reference
  for _, record in ipairs(records) do
    local name = strip_dot(record.name or "")
    if string.lower(trim(record.type or "")) == "txt"
      and (name == sub or name == fqdn)
      and record.data == challenge.value then
      reference = record.reference
      break
    end
  end

  if not reference then
    lactssl.log.debug("metaname: no matching TXT record for " .. fqdn)
    return true
  end

  local result, deleteErr = rpc("delete_dns_record", { account, key, zone, reference })
  if result == nil and deleteErr then
    local message = string.lower(tostring(deleteErr))
    if string.find(message, "not found", 1, true) or string.find(message, "does not exist", 1, true)
      or string.find(message, "unknown", 1, true)
      or string.find(message, "invalid reference", 1, true) then
      lactssl.log.debug("metaname: record already absent for " .. fqdn)
      return true
    end
    return nil, deleteErr
  end
  return true
end

return plugin
