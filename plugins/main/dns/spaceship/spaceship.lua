-- lactssl-plugin-files: {"i18n.json":"bfa7cc799837ba94b754457b5d96bf0213bf4875533b396a66fdbe9ff102b55e","plugin.json":"e2f4b0500afbd7dc80fea5fff8931a4ebc81aa8e2d1750ae8010d0b00b3fa07a"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "spaceship",
  name = "Spaceship",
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
            key = "api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            type = "text",
          },
          {
            key = "api_secret",
            label = "",
            label_key = "meta.field.api_secret.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "spaceship",
        name = "Spaceship",
      },
    },
  },
}

local BASE_URL = "https://spaceship.dev/api/v1"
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
    return nil, "spaceship " .. action .. " returned invalid JSON"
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

local function credentials(ctx)
  local cfg = (ctx and ctx.config) or {}
  local key = trim(lactssl.cfg.string(cfg, "api_key", ""))
  local secret = trim(lactssl.cfg.string(cfg, "api_secret", ""))
  if key == "" or secret == "" then
    return nil, nil, "spaceship credentials missing"
  end
  return key, secret
end

local function call(ctx, method, zone, payload)
  local key, secret, err = credentials(ctx)
  if not key then return nil, err end

  local options = {
    method = method,
    url = BASE_URL .. "/dns/records/" .. lactssl.encoding.url_path_escape(zone),
    headers = {
      ["Accept"] = "application/json",
      ["X-Api-Key"] = key,
      ["X-Api-Secret"] = secret,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function api_error(data)
  if type(data) == "table" and data.detail ~= nil and trim(tostring(data.detail)) ~= "" then
    return trim(tostring(data.detail))
  end
  return nil
end

local function get_records(ctx, zone)
  local response, err = call(ctx, "GET", zone, nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "spaceship list records failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list records")
  if not data then return nil, decodeErr end
  if type(data.items) ~= "table" then return {} end
  return data.items
end

function plugin.present(ctx)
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
      and tostring(record.value or "") == challenge.value then
      return true
    end
  end

  local response, err = call(ctx, "PUT", zone, {
    items = {
      { type = "TXT", name = name, value = challenge.value, ttl = TTL },
    },
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "spaceship add record failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "add record")
  if not data then return nil, decodeErr end
  local message = api_error(data)
  if message then return nil, "spaceship add record failed: " .. message end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)
  local name = subdomain(fqdn, zone)

  local response, err = call(ctx, "DELETE", zone, {
    { type = "TXT", name = name, value = challenge.value },
  })
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "spaceship delete record failed: " .. describe(response)
  end
  return true
end

return plugin
