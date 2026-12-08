-- lactssl-plugin-files: {"i18n.json":"6c735bc85f055ea67b735484dbdd2f20fcdf1749dc5fbac780a3abbf95861a6c","plugin.json":"47a03bd66cf18be68afc32a53d944ff92b4aa6fe4be53dfa4547d3dcbe2124cb"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "myaddr",
  name = "myaddr",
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
            key = "myaddr_private_keys_mapping",
            label = "Myaddr Private Keys Mapping",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "myaddr",
        name = "myaddr.{tools,dev,io}",
      },
    },
  },
}

local base_url = "https://myaddr.tools"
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

local function labels_of(name)
  local labels = {}
  for label in string.gmatch(name, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(text, 300)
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
  for _, endpoint in ipairs(doh_urls) do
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
  if name == target then return nil, "no subdomain because the domain and the zone are identical: " .. name end
  local suffix = "." .. target
  if string.sub(name, -#suffix) ~= suffix then
    return nil, name .. " is not a subdomain of " .. target
  end
  return string.sub(name, 1, #name - #suffix)
end

local function parse_mapping(raw)
  local result = {}
  raw = string.gsub(lactssl.util.trim(raw or ""), ",+$", "")
  if raw == "" then return result end
  for pair in string.gmatch(raw, "([^,]+)") do
    local key, value = string.match(pair, "^([^:]+):(.*)$")
    if not key then
      return nil, "incorrect pair: " .. pair
    end
    result[lactssl.util.trim(key)] = lactssl.util.trim(value)
  end
  return result
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local mapping, mapErr = parse_mapping(lactssl.cfg.string(ctx.config or {}, "myaddr_private_keys_mapping", ""))
  if not mapping then return nil, "myaddr " .. mapErr end
  if next(mapping) == nil then return nil, "myaddr private keys mapping is required" end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)

  local full, subErr = subdomain(fqdn, zone)
  if not full then return nil, "myaddr: " .. subErr end

  local after = string.match(full, "^[^.]+%.(.+)$")
  if not after then
    return nil, "myaddr: subdomain not found in: \"" .. full .. "\" (" .. fqdn .. ")"
  end

  local privateKey = mapping[after]
  if not privateKey then
    return nil, "myaddr: subdomain " .. after .. " not found in credentials, check your credentials map"
  end

  local response, err = lactssl.http.request({
    method = "POST",
    url = base_url .. "/update",
    headers = { ["Accept"] = "application/json", ["Content-Type"] = "application/json" },
    json = { key = privateKey, acme_challenge = challenge.value },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "myaddr update failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  -- TXT records are automatically removed by myaddr after a few minutes.
  return true
end

return plugin
