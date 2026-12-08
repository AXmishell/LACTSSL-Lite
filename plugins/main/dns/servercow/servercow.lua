-- lactssl-plugin-files: {"i18n.json":"bd09dee699b669b896624f6d00154619366d63ae0092ffa21d2b5d6ac93ae4b4","plugin.json":"409a21c8e44b30266de32528c075d88b60a725aca74448179514e3aa2aa005d5"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "servercow",
  name = "Servercow",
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
            key = "servercow_username",
            label = "",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "servercow_password",
            label = "",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "servercow",
        name = "Servercow",
      },
    },
  },
}

local BASE_URL = "https://api.servercow.de/dns/v1/domains"
local TTL = 120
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
  if err then
    return nil, "servercow " .. action .. " returned invalid JSON: " .. tostring(err)
  end
  return data
end

local function credentials(ctx)
  local cfg = (ctx and ctx.config) or {}
  local username = trim(lactssl.cfg.string(cfg, "servercow_username", ""))
  local password = trim(lactssl.cfg.string(cfg, "servercow_password", ""))
  if username == "" or password == "" then
    return nil, nil, "servercow username and password are required"
  end
  return username, password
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

local function call(ctx, method, path, payload)
  local username, password, err = credentials(ctx)
  if not username then return nil, err end

  local options = {
    method = method,
    url = BASE_URL .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Content-Type"] = "application/json",
      ["X-Auth-Username"] = username,
      ["X-Auth-Password"] = password,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function api_error(data)
  if type(data) == "table" and type(data.error) == "string" and trim(data.error) ~= "" then
    return trim(data.error)
  end
  return nil
end

local function content_list(record)
  local out = {}
  if type(record) ~= "table" then return out end
  if type(record.content) == "table" then
    for _, value in ipairs(record.content) do out[#out + 1] = tostring(value) end
  elseif record.content ~= nil then
    out[1] = tostring(record.content)
  end
  return out
end

local function contains(values, target)
  for _, value in ipairs(values) do
    if value == target then return true end
  end
  return false
end

local function find_txt(records, name)
  if type(records) ~= "table" then return nil end
  for _, record in ipairs(records) do
    if type(record) == "table"
      and string.upper(tostring(record.type or "")) == "TXT"
      and strip_dot(tostring(record.name or "")) == name then
      return record
    end
  end
  return nil
end

local function content_payload(values)
  if #values == 1 then return values[1] end
  return lactssl.json.array(values)
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)
  if zone == "" then return nil, "servercow could not determine zone for " .. fqdn end
  local name = subdomain(fqdn, zone)

  local path = "/" .. lactssl.encoding.url_path_escape(zone)
  local response, err = call(ctx, "GET", path, nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "servercow get records failed: " .. describe(response)
  end
  local records, decodeErr = decode(response, "get records")
  if not records then return nil, decodeErr end
  local message = api_error(records)
  if message then return nil, "servercow get records failed: " .. message end

  local record = find_txt(records, name)
  local values = {}
  local ttl = TTL
  if record then
    values = content_list(record)
    ttl = tonumber(record.ttl) or TTL
    if contains(values, challenge.value) then return true end
  end
  values[#values + 1] = challenge.value

  local payload = {
    name = name,
    type = "TXT",
    ttl = ttl,
    content = content_payload(values),
  }
  local created, createErr = call(ctx, "POST", path, payload)
  if createErr then return nil, createErr end
  if not created.ok then
    return nil, "servercow create record failed: " .. describe(created)
  end
  local createdData = decode(created, "create record")
  message = api_error(createdData)
  if message then return nil, "servercow create record failed: " .. message end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)
  if zone == "" then return nil, "servercow could not determine zone for " .. fqdn end
  local name = subdomain(fqdn, zone)

  local path = "/" .. lactssl.encoding.url_path_escape(zone)
  local response, err = call(ctx, "GET", path, nil)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "servercow get records failed: " .. describe(response)
  end
  local records, decodeErr = decode(response, "get records")
  if not records then return nil, decodeErr end
  local message = api_error(records)
  if message then return nil, "servercow get records failed: " .. message end

  local record = find_txt(records, name)
  if not record then
    lactssl.log.debug("servercow: no TXT record for " .. fqdn)
    return true
  end

  local values = content_list(record)
  if not contains(values, challenge.value) then
    lactssl.log.debug("servercow: challenge value already absent for " .. fqdn)
    return true
  end

  if #values == 1 then
    local removed, deleteErr = call(ctx, "DELETE", path, {
      name = tostring(record.name or name),
      type = "TXT",
      ttl = tonumber(record.ttl) or TTL,
      content = challenge.value,
    })
    if deleteErr then return nil, deleteErr end
    if removed.status ~= 404 and not removed.ok then
      return nil, "servercow delete record failed: " .. describe(removed)
    end
    local removedData = decode(removed, "delete record")
    message = api_error(removedData)
    if message then return nil, "servercow delete record failed: " .. message end
    return true
  end

  local remaining = {}
  for _, value in ipairs(values) do
    if value ~= challenge.value then remaining[#remaining + 1] = value end
  end
  local updated, updateErr = call(ctx, "POST", path, {
    name = tostring(record.name or name),
    type = "TXT",
    ttl = tonumber(record.ttl) or TTL,
    content = content_payload(remaining),
  })
  if updateErr then return nil, updateErr end
  if not updated.ok then
    return nil, "servercow update record failed: " .. describe(updated)
  end
  local updatedData = decode(updated, "update record")
  message = api_error(updatedData)
  if message then return nil, "servercow update record failed: " .. message end
  return true
end

return plugin
