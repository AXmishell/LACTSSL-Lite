-- lactssl-plugin-files: {"i18n.json":"095c615c2f29ff08e0e72fbf3f8adc1939a11318df1b5690aadb041c61c36dd8","plugin.json":"f2d2e83b160337ee96808c8a1b56faaed6ef27125f5eaa69e269fb6b2d163742"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "rainyun",
  name = "Rainyun DNS",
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
        id = "rainyun",
        name = "Rainyun DNS",
      },
    },
  },
}

local base_url = "https://api.v2.rainyun.com/product/"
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

local function api_key(ctx)
  return lactssl.cfg.string(ctx.config or {}, "api_key", "")
end

local function call(ctx, method, path, options)
  local key = api_key(ctx)
  if key == "" then return nil, "rainyun api_key is required" end

  local request = {
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["x-api-key"] = key,
    },
    timeout_ms = 30000,
  }
  if options then
    if options.query then request.query = options.query end
    if options.json then
      request.headers["Content-Type"] = "application/json"
      request.json = options.json
    end
  end
  return lactssl.http.request(request)
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "rainyun " .. action .. " returned invalid JSON"
  end
  return data
end

local function api_error(data)
  if type(data) == "table" and data.code ~= nil and tonumber(data.code) ~= 200 then
    return "code " .. tostring(data.code) .. ": " .. tostring(data.message or "")
  end
  return nil
end

local function find_domain_id(ctx, zone)
  local response, err = call(ctx, "GET", "domain", {
    query = { options = '{"columnFilters":{"domains.Domain":""},"sort":[],"page":1,"perPage":100}' },
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "rainyun list domains failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list domains")
  if decodeErr then return nil, decodeErr end
  local payload = data.data
  local records = type(payload) == "table" and payload.Records or nil
  if type(records) ~= "table" then
    return nil, "rainyun domain not found: " .. zone
  end

  local target = lower(unfqdn(zone))
  for _, domain in ipairs(records) do
    if lower(unfqdn(domain.domain)) == target and domain.id ~= nil then
      return tostring(domain.id)
    end
  end
  return nil, "rainyun domain not found: " .. zone
end

local function list_records(ctx, domainID)
  local response, err = call(ctx, "GET", "domain/" .. lactssl.encoding.url_path_escape(domainID) .. "/dns", {
    query = { limit = "100", page_no = "1" },
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "rainyun list records failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list records")
  if decodeErr then return nil, decodeErr end
  local payload = data.data
  local records = type(payload) == "table" and payload.Records or nil
  if type(records) ~= "table" then return {} end
  return records
end

local function record_matches(record, name, zone, value)
  if string.upper(tostring(record.type or "")) ~= "TXT" then return false end
  local content = tostring(record.value or "")
  if content ~= value and content ~= '"' .. value .. '"' then return false end
  local host = lower(unfqdn(tostring(record.host or "")))
  return host == name or host == name .. "." .. lower(zone)
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if api_key(ctx) == "" then return nil, "rainyun api_key is required" end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)

  local domainID, idErr = find_domain_id(ctx, zone)
  if not domainID then return nil, idErr end

  local name, subErr = subdomain(fqdn, zone)
  if not name then return nil, "rainyun: " .. subErr end

  local response, err = call(ctx, "POST",
    "domain/" .. lactssl.encoding.url_path_escape(domainID) .. "/dns", {
      json = {
        host = name,
        level = 10,
        line = "DEFAULT",
        ttl = ttl,
        type = "TXT",
        value = challenge.value,
      },
    })
  if err then return nil, err end
  if not response.ok then
    return nil, "rainyun add record failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "add record")
  if decodeErr then return nil, decodeErr end
  local apiErr = api_error(data)
  if apiErr then return nil, "rainyun add record failed: " .. apiErr end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if api_key(ctx) == "" then return nil, "rainyun api_key is required" end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)

  local domainID, idErr = find_domain_id(ctx, zone)
  if not domainID then
    if lactssl.util.contains(lower(tostring(idErr)), "domain not found") then return true end
    return nil, idErr
  end

  local name, subErr = subdomain(fqdn, zone)
  if not name then return nil, "rainyun: " .. subErr end

  local records, listErr = list_records(ctx, domainID)
  if not records then return nil, listErr end

  for _, record in ipairs(records) do
    if record_matches(record, name, zone, challenge.value) and record.record_id ~= nil then
      local response, err = call(ctx, "DELETE",
        "domain/" .. lactssl.encoding.url_path_escape(domainID) .. "/dns", {
          query = { record_id = tostring(record.record_id) },
        })
      if err then return nil, err end
      if response.status ~= 404 and not response.ok then
        return nil, "rainyun delete record failed: " .. describe(response)
      end
    end
  end
  return true
end

return plugin
