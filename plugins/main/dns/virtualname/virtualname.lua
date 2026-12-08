-- lactssl-plugin-files: {"i18n.json":"0be93808ce0c696be1e200bd08f2256cb12c6e89b4bd762b79d2f79a690940cb","plugin.json":"a58e92716d8b1de762df2a428f12929a8a07989fdbe98e040786b91ca8772b87"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "virtualname",
  name = "Virtualname DNS",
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
            key = "virtualname_token",
            label = "",
            label_key = "meta.field.token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "virtualname",
        name = "Virtualname DNS",
      },
    },
  },
}

local BASE_URL = "https://api.virtualname.net/v1"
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
  if err or type(data) ~= "table" then
    return nil, "virtualname " .. action .. " returned invalid JSON"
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

local function token_of(ctx)
  local token = trim(lactssl.cfg.string((ctx and ctx.config) or {}, "virtualname_token", ""))
  if token == "" then return nil, "virtualname missing credentials: token" end
  return token
end

local function call(ctx, method, path, query, payload)
  local token, err = token_of(ctx)
  if not token then return nil, err end

  local options = {
    method = method,
    url = BASE_URL .. path,
    headers = {
      ["Accept"] = "application/json",
      ["X-TCpanel-Token"] = token,
    },
    timeout_ms = 30000,
  }
  if query ~= nil then options.query = query end
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function zones_path()
  return "/dns/zones"
end

local function records_path(zone_id)
  return "/dns/zones/" .. lactssl.encoding.url_path_escape(tostring(zone_id)) .. "/records"
end

local function find_remote_zone(ctx, zone_name)
  local response, err = call(ctx, "GET", zones_path(), nil, nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "virtualname list zones failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list zones")
  if not data then return nil, decodeErr end
  local list = data
  if type(data.data) == "table" then list = data.data end
  if type(list) ~= "table" then return nil, "virtualname list zones returned no zones" end

  for _, zone in ipairs(list) do
    if type(zone) == "table" then
      local name = lower(zone.name or "")
      local human = lower(zone.human_name or "")
      if name == zone_name or human == zone_name then return zone end
    end
  end
  return nil, "virtualname zone not found: " .. zone_name
end

local function list_records(ctx, zone_id)
  local response, err = call(ctx, "GET", records_path(zone_id), { type = "TXT" }, nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "virtualname list records failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list records")
  if not data then return nil, decodeErr end
  local list = data
  if type(data.data) == "table" then list = data.data end
  if type(list) ~= "table" then return {} end
  return list
end

local function find_record(ctx, zone_id, name, value)
  local records, err = list_records(ctx, zone_id)
  if not records then return nil, err end
  for _, record in ipairs(records) do
    if type(record) == "table"
      and string.upper(tostring(record.type or "")) == "TXT"
      and lower(record.name or "") == name
      and tostring(record.content or "") == value then
      return record
    end
  end
  return nil
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone_name = find_zone(fqdn)
  local subdomain = subdomain_of(fqdn, zone_name)

  local zone, zoneErr = find_remote_zone(ctx, zone_name)
  if not zone then return nil, zoneErr end
  local zone_id = zone.id
  if zone_id == nil then return nil, "virtualname zone has no id" end

  local existing, findErr = find_record(ctx, zone_id, subdomain, challenge.value)
  if findErr then return nil, findErr end
  if existing then return true end

  local response, err = call(ctx, "POST", records_path(zone_id), nil, {
    record = {
      name = subdomain,
      type = "TXT",
      content = challenge.value,
      ttl = TTL,
    },
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "virtualname create record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone_name = find_zone(fqdn)
  local subdomain = subdomain_of(fqdn, zone_name)

  local zone, zoneErr = find_remote_zone(ctx, zone_name)
  if not zone then
    if string.find(zoneErr or "", "zone not found", 1, true) then return true end
    return nil, zoneErr
  end
  local zone_id = zone.id
  if zone_id == nil then return nil, "virtualname zone has no id" end

  local record, findErr = find_record(ctx, zone_id, subdomain, challenge.value)
  if findErr then return nil, findErr end
  if not record or record.id == nil then
    lactssl.log.debug("virtualname: TXT record already absent for " .. fqdn)
    return true
  end

  local response, err = call(ctx, "DELETE",
    records_path(zone_id) .. "/" .. lactssl.encoding.url_path_escape(tostring(record.id)), nil, nil)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "virtualname delete record failed: " .. describe(response)
  end
  return true
end

return plugin
