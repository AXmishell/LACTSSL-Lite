-- lactssl-plugin-files: {"i18n.json":"5bad1c0ba41bce7571acec52eb89a35dce038546ff98b703a5decc5d98a07b10","plugin.json":"d19a77b88ac266e81b191859e52cfb68736f0454b3e0b4431c6c8623ea45331d"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "hostingde",
  name = "hosting.de",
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
            key = "hostingde_zone_name",
            label = "",
            label_key = "meta.field.zone_name.label",
            type = "text",
          },
          {
            key = "hostingde_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            secret = true,
            type = "password",
          },
        },
        id = "hostingde",
        name = "hosting.de",
      },
    },
  },
}

local BASE_URL = "https://secure.hosting.de/api/dns/v1/json"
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
    return nil, "hostingde " .. action .. " returned invalid JSON"
  end
  return data
end

local function api_key(ctx)
  return lactssl.cfg.string(ctx.config or {}, "hostingde_api_key", "")
end

local function request(ctx, path, payload)
  local key = api_key(ctx)
  if key == "" then return nil, "hostingde api key is required" end
  payload.authToken = key
  return lactssl.http.request({
    method = "POST",
    url = BASE_URL .. path,
    headers = { ["Accept"] = "application/json" },
    json = payload,
    timeout_ms = 30000,
  })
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

local function find_zone(ctx, fqdn)
  local configured = trim(lactssl.cfg.string(ctx.config or {}, "hostingde_zone_name", ""))
  if configured ~= "" then return lower(configured) end
  return doh_zone(fqdn) or guessed_zone(fqdn)
end

local function zone_config(ctx, zone)
  local response, err = request(ctx, "/zoneConfigsFind", {
    filter = { field = "zoneName", value = zone },
    limit = 1,
    page = 1,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "hostingde find zone failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "find zone")
  if not data then return nil, decodeErr end
  local status = tostring(data.status or "")
  if status ~= "success" and status ~= "pending" then
    return nil, "hostingde find zone failed: " .. describe(response)
  end
  local list = data.response and data.response.data
  if type(list) ~= "table" or type(list[1]) ~= "table" then
    return nil, "hostingde zone not found: " .. zone
  end
  local config = list[1]
  config.name = zone
  return config
end

local function update_zone(ctx, zone, config, add, remove)
  local payload = { zoneConfig = config }
  if add ~= nil and #add > 0 then payload.recordsToAdd = lactssl.json.array(add) end
  if remove ~= nil and #remove > 0 then payload.recordsToDelete = lactssl.json.array(remove) end
  local response, err = request(ctx, "/zoneUpdate", payload)
  if err then return nil, err end
  if not response.ok then
    return nil, "hostingde update zone failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "update zone")
  if not data then return nil, decodeErr end
  local status = tostring(data.status or "")
  if status ~= "success" and status ~= "pending" then
    return nil, "hostingde update zone failed: " .. describe(response)
  end
  return data
end

local function has_record(data, name, content)
  local zone = data.response
  if type(zone) ~= "table" or type(zone.records) ~= "table" then return false end
  for _, record in ipairs(zone.records) do
    if type(record) == "table"
      and lower(record.name or "") == lower(name)
      and tostring(record.content or "") == content then
      return true
    end
  end
  return false
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone = find_zone(ctx, challenge.fqdn)
  local config, configErr = zone_config(ctx, zone)
  if not config then return nil, configErr end

  local name = unfqdn(challenge.fqdn)
  local data, err = update_zone(ctx, zone, config, {
    { type = "TXT", name = name, content = challenge.value, ttl = TTL },
  }, nil)
  if not data then return nil, err end
  if not has_record(data, name, '"' .. challenge.value .. '"') then
    return nil, "hostingde add record failed: created record was not returned"
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone = find_zone(ctx, challenge.fqdn)
  local config, configErr = zone_config(ctx, zone)
  if not config then return nil, configErr end

  local name = unfqdn(challenge.fqdn)
  local data, err = update_zone(ctx, zone, config, nil, {
    { type = "TXT", name = name, content = '"' .. challenge.value .. '"' },
  })
  if data then return true end
  local message = string.lower(tostring(err or ""))
  if string.find(message, "not found", 1, true)
    or string.find(message, "does not exist", 1, true)
    or string.find(message, "not exist", 1, true) then
    return true
  end
  return nil, err
end

return plugin
