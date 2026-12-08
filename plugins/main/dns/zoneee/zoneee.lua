-- lactssl-plugin-files: {"i18n.json":"3ad094d9338a8779f02d0f663095d2333907e17ced327f1044d7fe038c49aeed","plugin.json":"5d2debd2c48fc2d5c89bcf167827d120b5a106a1a83c9e8bd9d494c124f8d158"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "zoneee",
  name = "zone.ee",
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
            key = "zoneee_api_user",
            label = "API User",
            type = "text",
          },
          {
            key = "zoneee_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            secret = true,
            type = "password",
          },
          {
            key = "zoneee_endpoint",
            label = "Endpoint",
            type = "text",
          },
        },
        id = "zoneee",
        name = "zone.ee",
      },
    },
  },
}

local default_endpoint = "https://api.zone.eu/v2/"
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
          local owner = lower(tostring(record.name))
          if owner ~= "" then return owner end
        end
      end
    end
  end
  return nil
end

local function lookup_soa(name)
  for _, url in ipairs(doh_urls) do
    local response = lactssl.http.request({
      method = "GET",
      url = url,
      query = { name = name, type = "SOA" },
      headers = { ["Accept"] = "application/dns-json" },
      timeout_ms = 8000,
    })
    if response and response.ok then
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
  local labels = labels_of(fqdn)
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

local function credentials(ctx)
  local config = ctx.config or {}
  local user = trim(lactssl.cfg.string(config, "zoneee_api_user", ""))
  local key = trim(lactssl.cfg.string(config, "zoneee_api_key", ""))
  if user == "" then return nil, "zoneee api user is required" end
  if key == "" then return nil, "zoneee api key is required" end
  return user, key
end

local function base_url(ctx)
  local value = trim(lactssl.cfg.string(ctx.config or {}, "zoneee_endpoint", default_endpoint))
  if value == "" then value = default_endpoint end
  return (string.gsub(value, "/+$", ""))
end

local function request(ctx, method, path, payload)
  local user, key = credentials(ctx)
  if not user then return nil, key end
  local options = {
    method = method,
    url = base_url(ctx) .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = lactssl.util.basic_auth(user, key),
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then
    options.json = payload
    options.headers["Content-Type"] = "application/json"
  end
  return lactssl.http.request(options)
end

local function decode(response, action)
  if trim(response and response.body or "") == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if data == nil and not err then return {} end
  if err or type(data) ~= "table" then
    return nil, "zoneee " .. action .. " returned invalid JSON"
  end
  return data
end

local function txt_path(zone)
  return "/dns/" .. lactssl.encoding.url_path_escape(zone) .. "/txt"
end

local function records_of(response)
  local data, err = decode(response, "list txt records")
  if not data then return nil, err end
  if type(data) ~= "table" then return {} end
  return data
end

local function same_value(actual, expected)
  actual = tostring(actual or "")
  return actual == expected or actual == '"' .. expected .. '"'
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)
  if zone == "" then return nil, "zoneee could not determine the zone for " .. fqdn end

  local path = txt_path(zone)
  local response, err = request(ctx, "GET", path, nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "zoneee list txt records failed: " .. describe(response)
  end
  local records = records_of(response)
  if not records then return nil, "zoneee list txt records returned invalid JSON" end
  for _, record in ipairs(records) do
    if type(record) == "table" and same_value(record.destination, challenge.value) then
      return true
    end
  end

  response, err = request(ctx, "POST", path, { name = fqdn, destination = challenge.value })
  if err then return nil, err end
  if not response.ok then
    return nil, "zoneee add txt record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)
  if zone == "" then return nil, "zoneee could not determine the zone for " .. fqdn end

  local path = txt_path(zone)
  local response, err = request(ctx, "GET", path, nil)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "zoneee list txt records failed: " .. describe(response)
  end
  local records = records_of(response)
  if not records then return nil, "zoneee list txt records returned invalid JSON" end

  for _, record in ipairs(records) do
    if type(record) == "table" and same_value(record.destination, challenge.value) then
      local id = trim(record.id or "")
      if id ~= "" then
        local result, deleteErr = request(ctx, "DELETE", path .. "/" .. lactssl.encoding.url_path_escape(id), nil)
        if deleteErr then return nil, deleteErr end
        if not result.ok and result.status ~= 404 then
          return nil, "zoneee remove txt record failed: " .. describe(result)
        end
      end
    end
  end
  return true
end

return plugin
