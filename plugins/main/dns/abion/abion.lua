-- lactssl-plugin-files: {"i18n.json":"545a614c66a0d24651f9db711c4fe3f430ed935607334362d41ce72bc98522e8","plugin.json":"7446eeb2ea481df7d8eda1528d1fb674c66e26c85903dc39ad32497a345a92d2"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "abion",
  name = "Abion",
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
            key = "abion_api_key",
            label = "API key",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "abion",
        name = "Abion",
      },
    },
  },
}

local base_url = "https://api.abion.com"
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
  if lactssl.cfg.string(ctx.config or {}, "abion_api_key", "") == "" then
    return nil, "abion api key is required"
  end
  return true
end

local function api_request(ctx, method, path, payload)
  local api_key = lactssl.cfg.string(ctx.config or {}, "abion_api_key", "")
  if api_key == "" then return nil, "abion api key is required" end

  local options = {
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["X-API-KEY"] = api_key,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then
    options.headers["Content-Type"] = "application/json"
    options.json = payload
  end
  return lactssl.http.request(options)
end

local function api_request_raw(ctx, method, path, body)
  local api_key = lactssl.cfg.string(ctx.config or {}, "abion_api_key", "")
  if api_key == "" then return nil, "abion api key is required" end
  return lactssl.http.request({
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["X-API-KEY"] = api_key,
      ["Content-Type"] = "application/json",
    },
    body = body,
    content_type = "application/json",
    timeout_ms = 30000,
  })
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "abion " .. action .. " returned invalid JSON"
  end
  return data
end

local function get_zone(ctx, name)
  local response, err = api_request(ctx, "GET",
    "/v1/zones/" .. lactssl.encoding.url_path_escape(name), nil)
  if err then return nil, err end
  if not response.ok then return nil, describe(response) end
  local data, decodeErr = decode(response, "get zone")
  if decodeErr then return nil, decodeErr end
  if type(data.data) ~= "table" then
    return nil, "abion zone response is missing data"
  end
  return data.data
end

local function list_zones(ctx)
  local found = nil
  for offset = 0, 10000, 100 do
    local response, err = lactssl.http.request({
      method = "GET",
      url = base_url .. "/v1/zones",
      query = { offset = tostring(offset), limit = "100" },
      headers = {
        ["Accept"] = "application/json",
        ["X-API-KEY"] = lactssl.cfg.string(ctx.config or {}, "abion_api_key", ""),
      },
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if not response.ok then return nil, describe(response) end
    local data, decodeErr = decode(response, "list zones")
    if decodeErr then return nil, decodeErr end
    local items = data.data
    if type(items) ~= "table" or #items == 0 then break end
    for _, zone in ipairs(items) do
      found = found or {}
      found[#found + 1] = zone
    end
    if #items < 100 then break end
  end
  return found or {}
end

local function choose_zone(ctx, fqdn, preferred)
  local direct = nil
  local directErr = nil
  if preferred and preferred ~= "" then
    direct, directErr = get_zone(ctx, preferred)
    if direct then return direct, lower(unfqdn(preferred)) end
  end

  local zones, err = list_zones(ctx)
  if err then return nil, nil, err end
  local best = nil
  local bestName = nil
  for _, zone in ipairs(zones) do
    local name = lower(unfqdn(tostring(zone.id or "")))
    if name ~= "" and zone_is_suffix(name, fqdn) then
      if bestName == nil or #name > #bestName then
        best = zone
        bestName = name
      end
    end
  end
  if best then return best, bestName end
  if directErr then
    return nil, nil, "abion zone lookup failed: " .. directErr
  end
  return nil, nil, "abion zone not found for " .. fqdn
end

local function existing_txt(zone, name)
  local attributes = zone and zone.attributes
  local records = attributes and attributes.records
  local node = records and records[name]
  local txt = node and node.TXT
  if type(txt) ~= "table" then return {} end
  return txt
end

local function record_value(record)
  return tostring(record.rdata or record.data or record.value or "")
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local preferred = find_zone(fqdn)

  local zone, zoneName, zoneErr = choose_zone(ctx, fqdn, preferred)
  if not zone then return nil, zoneErr end

  local name, subErr = subdomain(fqdn, zoneName)
  if not name then return nil, "abion: " .. subErr end

  local data = {}
  for _, record in ipairs(existing_txt(zone, name)) do
    data[#data + 1] = record
    if record_value(record) == challenge.value then return true end
  end
  data[#data + 1] = { ttl = ttl, rdata = challenge.value, comments = "lego" }

  local records = {}
  records[name] = { TXT = data }

  local response, err = api_request(ctx, "PATCH",
    "/v1/zones/" .. lactssl.encoding.url_path_escape(zoneName), {
      data = {
        type = "zone",
        id = zoneName,
        attributes = { records = records },
      },
    })
  if err then return nil, err end
  if not response.ok then
    return nil, "abion update zone failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local preferred = find_zone(fqdn)

  local zone, zoneName, zoneErr = choose_zone(ctx, fqdn, preferred)
  if not zone then
    local text = lower(tostring(zoneErr))
    if string.find(text, "not found", 1, true) then return true end
    return nil, zoneErr
  end

  local name, subErr = subdomain(fqdn, zoneName)
  if not name then return nil, "abion: " .. subErr end

  local current = existing_txt(zone, name)
  local kept = {}
  local removed = false
  for _, record in ipairs(current) do
    if record_value(record) == challenge.value then
      removed = true
    else
      kept[#kept + 1] = record
    end
  end
  if not removed then return true end

  local records = {}
  records[name] = { TXT = lactssl.json.array(kept) }

  local response, err
  if #kept == 0 then
    -- Abion uses JSON Merge Patch: null removes the TXT rrset. The Lua
    -- JSON encoder cannot emit null, so build this one patch explicitly.
    local body = '{"data":{"type":"zone","id":"' .. zoneName
      .. '","attributes":{"records":{"' .. name .. '":{"TXT":null}}}}}'
    response, err = api_request_raw(ctx, "PATCH",
      "/v1/zones/" .. lactssl.encoding.url_path_escape(zoneName), body)
  else
    response, err = api_request(ctx, "PATCH",
      "/v1/zones/" .. lactssl.encoding.url_path_escape(zoneName), {
        data = {
          type = "zone",
          id = zoneName,
          attributes = { records = records },
        },
      })
  end
  if err then return nil, err end
  if not response.ok then
    return nil, "abion update zone failed: " .. describe(response)
  end
  return true
end

return plugin
