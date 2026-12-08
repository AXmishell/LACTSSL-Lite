-- lactssl-plugin-files: {"i18n.json":"f9b08112647bdb9beca837286cab46458607699384fe7ef817ed16a7befe1fd3","icon.svg":"d3a7dc7e55d0e9008587f1407af6c6fa197bb2b207b841a05a881d523a4c3dfb","plugin.json":"74a672d7cd89211927ce3681ced508a9fb15f9a26c68b6d85b38c75516d08ffb"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "hetzner",
  name = "Hetzner",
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
            secret = true,
            type = "password",
          },
        },
        id = "hetzner",
        name = "Hetzner",
      },
    },
  },
}

local BASE_URL = "https://api.hetzner.cloud/v1"
local TTL = 120

local second_level = {
  ["co.uk"] = true, ["org.uk"] = true, ["me.uk"] = true,
  ["com.au"] = true, ["net.au"] = true, ["org.au"] = true,
  ["co.jp"] = true, ["co.nz"] = true, ["co.za"] = true,
  ["com.cn"] = true, ["net.cn"] = true, ["org.cn"] = true, ["gov.cn"] = true,
  ["com.hk"] = true, ["com.tw"] = true, ["co.kr"] = true, ["com.sg"] = true,
  ["com.mx"] = true, ["com.tr"] = true, ["co.in"] = true, ["co.il"] = true,
  ["com.ar"] = true, ["com.pl"] = true, ["co.id"] = true, ["com.my"] = true,
  ["com.vn"] = true, ["co.th"] = true, ["com.ph"] = true, ["com.br"] = true,
}

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function unfqdn(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function lower(value)
  return string.lower(unfqdn(value))
end

local function describe(response)
  local body = trim(response and response.body or "")
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(body, 300)
end

local function decode(response, action)
  if response.body == nil or trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "hetzner " .. action .. " returned invalid JSON"
  end
  return data
end

local function token(ctx)
  local value = lactssl.cfg.string(ctx.config or {}, "api_key", "")
  if value == "" then return nil, "hetzner api key is required" end
  return value
end

local function request(ctx, method, path, payload)
  local accessToken, err = token(ctx)
  if not accessToken then return nil, err end
  local options = {
    method = method,
    url = BASE_URL .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. accessToken,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function labels_of(name)
  local labels = {}
  for label in string.gmatch(name, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function doh_zone(fqdn)
  local response, err = lactssl.http.request({
    method = "GET",
    url = "https://cloudflare-dns.com/dns-query",
    query = { name = unfqdn(fqdn) .. ".", type = "SOA" },
    headers = { ["Accept"] = "application/dns-json" },
    timeout_ms = 8000,
  })
  if err or not response.ok then return nil end
  local data = lactssl.json.decode(response.body or "")
  if type(data) ~= "table" then return nil end
  for _, key in ipairs({ "Answer", "Authority" }) do
    local records = data[key]
    if type(records) == "table" then
      for _, record in ipairs(records) do
        if tonumber(record.type or 0) == 6 and record.name then
          local zone = lower(record.name)
          if zone ~= "" then return zone end
        end
      end
    end
  end
  return nil
end

local function guessed_zone(fqdn)
  local labels = labels_of(lower(fqdn))
  if #labels <= 2 then return table.concat(labels, ".") end
  local lastTwo = labels[#labels - 1] .. "." .. labels[#labels]
  if second_level[lastTwo] and #labels >= 3 then
    return labels[#labels - 2] .. "." .. lastTwo
  end
  return lastTwo
end

local function find_zone(fqdn)
  return doh_zone(fqdn) or guessed_zone(fqdn)
end

local function subdomain(fqdn, zone)
  local name = lower(fqdn)
  local suffix = "." .. lower(zone)
  if string.sub(name, -#suffix) == suffix then
    return string.sub(name, 1, #name - #suffix)
  end
  return name
end

local function rrset_path(zone, sub)
  return "/zones/" .. lactssl.encoding.url_path_escape(zone)
    .. "/rrsets/" .. lactssl.encoding.url_path_escape(sub) .. "/TXT"
end

local function quoted(value)
  return '"' .. value .. '"'
end

local function rrset_values(response)
  local data = decode(response, "get rrset")
  if not data then return {} end
  local rrset = data.rrset or data
  local out = {}
  if type(rrset) ~= "table" or type(rrset.records) ~= "table" then return out end
  for _, record in ipairs(rrset.records) do
    if type(record) == "table" then
      out[#out + 1] = tostring(record.value or "")
    else
      out[#out + 1] = tostring(record)
    end
  end
  return out
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone = find_zone(challenge.fqdn)
  local sub = subdomain(challenge.fqdn, zone)
  local path = rrset_path(zone, sub)
  local value = quoted(challenge.value)

  local existing, getErr = request(ctx, "GET", path, nil)
  if getErr then return nil, getErr end
  if existing.ok then
    for _, current in ipairs(rrset_values(existing)) do
      if current == value then return true end
    end
  elseif existing.status ~= 404 then
    return nil, "hetzner get rrset failed: " .. describe(existing)
  end

  local response, err = request(ctx, "POST", path .. "/actions/add_records", {
    ttl = TTL,
    records = lactssl.json.array({ { value = value } }),
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "hetzner add rrset records failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone = find_zone(challenge.fqdn)
  local sub = subdomain(challenge.fqdn, zone)
  local path = rrset_path(zone, sub)
  local value = quoted(challenge.value)

  local existing, getErr = request(ctx, "GET", path, nil)
  if getErr then return nil, getErr end
  if existing.status == 404 then return true end
  if not existing.ok then
    return nil, "hetzner get rrset failed: " .. describe(existing)
  end

  local found = false
  for _, current in ipairs(rrset_values(existing)) do
    if current == value then found = true end
  end
  if not found then return true end

  local response, err = request(ctx, "POST", path .. "/actions/remove_records", {
    records = lactssl.json.array({ { value = value } }),
  })
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "hetzner remove rrset records failed: " .. describe(response)
  end
  return true
end

return plugin
