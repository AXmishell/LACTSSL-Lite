-- lactssl-plugin-files: {"i18n.json":"7893f073481c36cd136b610b7c7b11bec31d370d8568c4c19f513f78eec31823","plugin.json":"5068e22d2207a15913dc3b249dff96c0b7d5dfd529bcb04f438562cf6b658b32"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "simply",
  name = "Simply.com",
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
            key = "simply_account_name",
            label = "Account Name",
            required = true,
            type = "text",
          },
          {
            key = "simply_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "simply",
        name = "Simply.com",
      },
    },
  },
}

local BASE_URL = "https://api.simply.com/2"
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
    return nil, "simply " .. action .. " returned invalid JSON"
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

local function subdomain(fqdn, zone)
  local name = lower(fqdn)
  local target = lower(zone)
  if name == target then return "@" end
  local suffix = "." .. target
  if string.sub(name, -#suffix) == suffix then
    return string.sub(name, 1, #name - #suffix)
  end
  return name
end

local function api_key(ctx)
  local key = trim(lactssl.cfg.string((ctx and ctx.config) or {}, "simply_api_key", ""))
  if key == "" then return nil, "simply missing credentials: api key" end
  return key
end

local function call(ctx, method, path, payload)
  local key, err = api_key(ctx)
  if not key then return nil, err end

  local options = {
    method = method,
    url = BASE_URL .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. key,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function records_path(zone)
  return "/my/products/" .. lactssl.encoding.url_path_escape(zone) .. "/dns/records"
end

local function api_error(data)
  if type(data) == "table" and data.error ~= nil and trim(tostring(data.error)) ~= "" then
    return trim(tostring(data.error))
  end
  return nil
end

local function get_records(ctx, zone)
  local response, err = call(ctx, "GET", records_path(zone), nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "simply list records failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list records")
  if not data then return nil, decodeErr end
  local message = api_error(data)
  if message then return nil, "simply list records failed: " .. message end
  if type(data.records) ~= "table" then return {} end
  return data.records
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)
  local name = subdomain(fqdn, zone)

  -- 已存在同值记录时直接成功，保证重复 present 不会写入重复记录。
  local records, listErr = get_records(ctx, zone)
  if not records then return nil, listErr end
  for _, record in ipairs(records) do
    if type(record) == "table"
      and string.upper(tostring(record.type or "")) == "TXT"
      and tostring(record.name or "") == name
      and tostring(record.data or "") == challenge.value then
      return true
    end
  end

  local response, err = call(ctx, "POST", records_path(zone), {
    name = name,
    data = challenge.value,
    type = "TXT",
    ttl = TTL,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "simply add record failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "add record")
  if data then
    local message = api_error(data)
    if message then return nil, "simply add record failed: " .. message end
  elseif decodeErr then
    return nil, decodeErr
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)
  local name = subdomain(fqdn, zone)

  local records, listErr = get_records(ctx, zone)
  if not records then return nil, listErr end

  for _, record in ipairs(records) do
    if type(record) == "table"
      and string.upper(tostring(record.type or "")) == "TXT"
      and tostring(record.name or "") == name
      and tostring(record.data or "") == challenge.value
      and record.record_id ~= nil then
      local response, err = call(ctx, "DELETE",
        records_path(zone) .. "/" .. lactssl.encoding.url_path_escape(tostring(record.record_id)), nil)
      if err then return nil, err end
      if response.status ~= 404 and not response.ok then
        return nil, "simply delete record failed: " .. describe(response)
      end
    end
  end
  return true
end

return plugin
