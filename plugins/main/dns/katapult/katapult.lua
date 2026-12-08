-- lactssl-plugin-files: {"i18n.json":"3c86bef5841994bdff66ada4590eb682118e2b76aa11960d34848d3b922f460f","plugin.json":"0a9f818ba26c54d01462169a4f630e42de73269c28c3d398e3d4568aac414788"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "katapult",
  name = "Katapult",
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
            key = "katapult_api_key",
            label = "API key",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "katapult",
        name = "Katapult",
      },
    },
  },
}

local base_url = "https://api.katapult.io/core/v1"
local ttl = 120
local doh_urls = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://cloudflare-dns.com/dns-query",
}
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

local function unfqdn(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(text, 300)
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
          local owner = lower(unfqdn(tostring(record.name)))
          if owner ~= "" then return owner end
        end
      end
    end
  end
  return nil
end

local function lookup_soa(name)
  for _, url in ipairs(doh_urls) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = url,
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

local function guessed_zone(fqdn)
  local labels = labels_of(lower(unfqdn(fqdn)))
  if #labels <= 2 then return table.concat(labels, ".") end
  local last_two = labels[#labels - 1] .. "." .. labels[#labels]
  if second_level[last_two] and #labels >= 3 then
    return labels[#labels - 2] .. "." .. last_two
  end
  return last_two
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
  return guessed_zone(fqdn)
end

local function subdomain(fqdn, zone)
  local name = lower(unfqdn(fqdn))
  local target = lower(unfqdn(zone))
  if name == target then
    return nil, "no subdomain because the domain and the zone are identical: " .. name
  end
  local suffix = "." .. target
  if string.sub(name, -#suffix) ~= suffix then
    return nil, name .. " is not a subdomain of " .. target
  end
  return string.sub(name, 1, #name - #suffix)
end

local function check_credentials(ctx)
  if lactssl.cfg.string(ctx.config or {}, "katapult_api_key", "") == "" then
    return nil, "katapult API key is required"
  end
  return true
end

local function api_request(ctx, method, path, query, payload)
  local api_key = lactssl.cfg.string(ctx.config or {}, "katapult_api_key", "")
  if api_key == "" then return nil, "katapult API key is required" end

  local options = {
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. api_key,
    },
    timeout_ms = 30000,
  }
  if query ~= nil then options.query = query end
  if payload ~= nil then
    options.headers["Content-Type"] = "application/json"
    options.json = payload
  end
  return lactssl.http.request(options)
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "katapult " .. action .. " returned invalid JSON"
  end
  return data
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local zone = find_zone(fqdn)

  local name, subErr = subdomain(fqdn, zone)
  if not name then return nil, "katapult: " .. subErr end

  local response, err = api_request(ctx, "POST", "/dns_zones/dns_zone/records", nil, {
    dns_zone = { name = zone },
    properties = {
      name = name,
      type = "TXT",
      ttl = ttl,
      content = { TXT = { content = challenge.value } },
    },
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "katapult create record failed: " .. describe(response)
  end
  return true
end

local function record_content(record)
  local values = {}
  if record.content ~= nil then values[#values + 1] = tostring(record.content) end
  local attributes = record.content_attributes
  if type(attributes) == "table" and type(attributes.TXT) == "table" then
    values[#values + 1] = tostring(attributes.TXT.content or "")
  end
  return values
end

local function has_content(record, expected)
  for _, value in ipairs(record_content(record)) do
    if value == expected or value == '"' .. expected .. '"' then return true end
  end
  return false
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local zone = find_zone(fqdn)

  local name, subErr = subdomain(fqdn, zone)
  if not name then return nil, "katapult: " .. subErr end

  local response, err = api_request(ctx, "GET", "/dns_zones/dns_zone/records", {
    ["dns_zone[name]"] = zone,
  }, nil)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "katapult list records failed: " .. describe(response)
  end

  local data, decodeErr = decode(response, "list records")
  if decodeErr then return nil, decodeErr end
  local records = data.dns_records
  if type(records) ~= "table" then return true end

  for _, record in ipairs(records) do
    local record_type = lower(tostring(record.type or ""))
    local full_name = lower(unfqdn(tostring(record.full_name or "")))
    local record_name = lower(unfqdn(tostring(record.name or "")))
    if record.id ~= nil and record_type == "txt"
      and (full_name == fqdn or record_name == name)
      and has_content(record, challenge.value) then
      local deleteResponse, deleteErr = api_request(ctx, "DELETE",
        "/dns_zones/dns_record", nil, {
          dns_record = { id = tostring(record.id) },
        })
      if deleteErr then return nil, deleteErr end
      if deleteResponse.status ~= 404 and not deleteResponse.ok then
        return nil, "katapult delete record failed: " .. describe(deleteResponse)
      end
    end
  end
  return true
end

return plugin
