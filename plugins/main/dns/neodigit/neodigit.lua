-- lactssl-plugin-files: {"i18n.json":"14c368ad031f9fd8d624813bb20389f79b1c1c9d1f9e1f381e6684a6f2bde339","plugin.json":"ce820dc65e57c4fa1741f347a38c3a0b270bb81a32e2d26ec711c2be2793915e"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "neodigit",
  name = "Neodigit",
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
            key = "neodigit_token",
            label = "",
            label_key = "meta.field.token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "neodigit",
        name = "Neodigit",
      },
    },
  },
}

local base_url = "https://api.neodigit.net/v1"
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
  if lactssl.cfg.string(ctx.config or {}, "neodigit_token", "") == "" then
    return nil, "neodigit token is required"
  end
  return true
end

local function call(ctx, method, path, payload)
  local token = lactssl.cfg.string(ctx.config or {}, "neodigit_token", "")
  if token == "" then return nil, "neodigit token is required" end

  local options = {
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["X-TCpanel-Token"] = token,
    },
    timeout_ms = 30000,
  }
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
    return nil, "neodigit " .. action .. " returned invalid JSON"
  end
  return data
end

local function find_zone_id(ctx, zoneName)
  local response, err = call(ctx, "GET", "/dns/zones", nil)
  if err then return nil, err end
  local zones, decodeErr = decode(response, "list zones")
  if decodeErr then return nil, decodeErr end
  if not response.ok then
    return nil, "neodigit list zones failed: " .. describe(response)
  end
  if type(zones) ~= "table" then
    return nil, "neodigit zone not found: " .. zoneName
  end

  local target = lower(unfqdn(zoneName))
  for _, zone in ipairs(zones) do
    if lower(unfqdn(zone.name)) == target or lower(unfqdn(zone.human_name)) == target then
      if zone.id ~= nil then return tostring(zone.id), zone end
    end
  end
  return nil, "neodigit zone not found: " .. zoneName
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zoneName = find_zone(fqdn)

  local zoneID, zoneErr = find_zone_id(ctx, zoneName)
  if not zoneID then return nil, zoneErr end

  local name, subErr = subdomain(fqdn, zoneName)
  if not name then return nil, "neodigit: " .. subErr end

  local response, err = call(ctx, "POST",
    "/dns/zones/" .. lactssl.encoding.url_path_escape(zoneID) .. "/records", {
      record = { name = name, type = "TXT", content = challenge.value, ttl = ttl },
    })
  if err then return nil, err end
  local data, decodeErr = decode(response, "create record")
  if decodeErr then return nil, decodeErr end
  if not response.ok then
    return nil, "neodigit create record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zoneName = find_zone(fqdn)

  local zoneID, zoneErr = find_zone_id(ctx, zoneName)
  if not zoneID then
    local text = lower(tostring(zoneErr))
    if string.find(text, "zone not found", 1, true) then return true end
    return nil, zoneErr
  end

  local name, subErr = subdomain(fqdn, zoneName)
  if not name then return nil, "neodigit: " .. subErr end

  local listResponse, err = call(ctx, "GET",
    "/dns/zones/" .. lactssl.encoding.url_path_escape(zoneID) .. "/records?type=TXT", nil)
  if err then return nil, err end
  local records, decodeErr = decode(listResponse, "list records")
  if decodeErr then return nil, decodeErr end
  if not listResponse.ok then
    return nil, "neodigit list records failed: " .. describe(listResponse)
  end

  if type(records) ~= "table" then return true end
  for _, record in ipairs(records) do
    if string.upper(tostring(record.type or "")) == "TXT"
      and tostring(record.name or "") == name
      and tostring(record.content or "") == challenge.value
      and record.id ~= nil then
      local deleteResponse, deleteErr = call(ctx, "DELETE",
        "/dns/zones/" .. lactssl.encoding.url_path_escape(zoneID)
          .. "/records/" .. lactssl.encoding.url_path_escape(tostring(record.id)), nil)
      if deleteErr then return nil, deleteErr end
      if deleteResponse.status ~= 404 and not deleteResponse.ok then
        return nil, "neodigit delete record failed: " .. describe(deleteResponse)
      end
    end
  end
  return true
end

return plugin
