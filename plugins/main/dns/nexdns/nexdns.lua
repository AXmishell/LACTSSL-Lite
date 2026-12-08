-- lactssl-plugin-files: {"i18n.json":"28870f3a6a014c82c6d8bdfda2ab0ddc26ce7bc3eb130093a103c974afcd2cba","plugin.json":"a21778a90e281569bec2828b8f75bab2a17cedd61b22a7341d865ee7a18e9614"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "nexdns",
  name = "NexDNS",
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
            key = "nexdns_api_token",
            label = "API token",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "nexdns",
        name = "NexDNS",
      },
    },
  },
}

local base_url = "https://api.nexdns.tech/v1"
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
  return "HTTP " .. tostring(response and response.status or 0) .. " " .. lactssl.util.truncate_utf8(text, 300)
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
  if name == target then return "@" end
  local suffix = "." .. target
  if string.sub(name, -#suffix) ~= suffix then
    return nil, name .. " is not a subdomain of " .. target
  end
  return string.sub(name, 1, #name - #suffix)
end

local function token(ctx)
  local value = lactssl.cfg.string(ctx.config or {}, "nexdns_api_token", "")
  if value == "" then return nil, "nexdns: nexdns_api_token is required" end
  return value
end

local function request(ctx, method, path, options)
  local value, err = token(ctx)
  if not value then return nil, err end
  options = options or {}
  options.method = method
  options.url = base_url .. path
  options.headers = {
    ["Accept"] = "application/json",
    ["Authorization"] = "Bearer " .. value,
  }
  options.timeout_ms = options.timeout_ms or 30000
  return lactssl.http.request(options)
end

local function find_zone_id(ctx, name)
  local response, err = request(ctx, "GET", "/zones", {
    query = { search = name, per_page = "100" },
  })
  if err then return nil, err end
  if not response.ok then return nil, "nexdns: list zones failed: " .. describe(response) end

  local data = lactssl.json.decode(response.body or "")
  if type(data) ~= "table" or type(data.data) ~= "table" then return nil, "nexdns: invalid zones response" end

  local target = lower(unfqdn(name))
  for _, zone in ipairs(data.data) do
    if lower(unfqdn(tostring(zone.name or ""))) == target and zone.id ~= nil then
      return tostring(zone.id)
    end
  end
  return nil, "nexdns: zone not found: " .. name
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)
  local name, subErr = subdomain(fqdn, zone)
  if not name then return nil, "nexdns: " .. subErr end

  local zoneID, zoneErr = find_zone_id(ctx, zone)
  if not zoneID then return nil, zoneErr end

  local response, err = request(ctx, "POST",
    "/zones/" .. lactssl.encoding.url_path_escape(zoneID) .. "/records", {
      json = { name = name, type = "TXT", content = challenge.value, ttl = ttl },
    })
  if err then return nil, err end
  if not response.ok then return nil, "nexdns: create record failed: " .. describe(response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)
  local name, subErr = subdomain(fqdn, zone)
  if not name then
    local text = lower(tostring(subErr))
    if string.find(text, "not a subdomain", 1, true) then return true end
    return nil, "nexdns: " .. subErr
  end

  local zoneID, zoneErr = find_zone_id(ctx, zone)
  if not zoneID then
    local text = lower(tostring(zoneErr))
    if string.find(text, "zone not found", 1, true) then return true end
    return nil, zoneErr
  end

  local response, err = request(ctx, "GET",
    "/zones/" .. lactssl.encoding.url_path_escape(zoneID) .. "/records", {
      query = { type = "TXT", name = name },
    })
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then return nil, "nexdns: list records failed: " .. describe(response) end

  local data = lactssl.json.decode(response.body or "")
  if type(data) ~= "table" or type(data.data) ~= "table" then return true end

  for _, record in ipairs(data.data) do
    local recordName = lower(unfqdn(tostring(record.name or "")))
    if tostring(record.type or "") == "TXT"
      and (recordName == lower(name) or recordName == lower(fqdn))
      and tostring(record.content or "") == challenge.value
      and record.id ~= nil then
      local deleted, deleteErr = request(ctx, "DELETE",
        "/zones/" .. lactssl.encoding.url_path_escape(zoneID)
          .. "/records/" .. lactssl.encoding.url_path_escape(tostring(record.id)))
      if deleteErr then return nil, deleteErr end
      if not deleted.ok and deleted.status ~= 404 then
        return nil, "nexdns: delete record failed: " .. describe(deleted)
      end
    end
  end
  return true
end

return plugin
