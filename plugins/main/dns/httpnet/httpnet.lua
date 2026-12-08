-- lactssl-plugin-files: {"i18n.json":"d61c4e3c661203dcf92f6f1b55d81e1b9d1fd6eeca55240194c8c3533f7fa3be","plugin.json":"3321a2a1a11a37b499bbd80d6aaff9926ea5ca8f5477d43929d9de802a2f5090"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "httpnet",
  name = "http.net",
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
            key = "httpnet_zone_name",
            label = "",
            label_key = "meta.field.zone_name.label",
            type = "text",
          },
          {
            key = "httpnet_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            type = "password",
          },
        },
        id = "httpnet",
        name = "http.net",
      },
    },
  },
}

local base_url = "https://partner.http.net/api/dns/v1/json"
local ttl = 300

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
          local zone = string.lower(unfqdn(tostring(record.name)))
          if zone ~= "" then return zone end
        end
      end
    end
  end
  return nil
end

local function guessed_zone(fqdn)
  local labels = labels_of(string.lower(unfqdn(fqdn)))
  if #labels <= 2 then return table.concat(labels, ".") end
  local last_two = labels[#labels - 1] .. "." .. labels[#labels]
  if second_level[last_two] and #labels >= 3 then
    return labels[#labels - 2] .. "." .. last_two
  end
  return last_two
end

local function find_zone(fqdn)
  return doh_zone(fqdn) or guessed_zone(fqdn)
end

local function settings(ctx)
  local config = ctx.config or {}
  local api_key = lactssl.cfg.string(config, "httpnet_api_key", "")
  if api_key == "" then return nil, "httpnet api key is required" end
  return {
    api_key = api_key,
    zone_name = unfqdn(lactssl.cfg.string(config, "httpnet_zone_name", "")),
  }
end

local function post(ctx, action, payload)
  local conf, conf_err = settings(ctx)
  if not conf then return nil, conf_err end
  payload.authToken = conf.api_key
  local response, err = lactssl.http.request({
    method = "POST",
    url = base_url .. "/" .. action,
    headers = { ["Accept"] = "application/json" },
    json = payload,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  return response, conf
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "httpnet " .. action .. " returned invalid JSON"
  end
  return data
end

local function api_ok(data, response)
  if not response.ok then return false end
  local status = string.lower(tostring((data and data.status) or ""))
  return status == "success" or status == "pending"
end

local function zone_config(ctx, zone_name)
  local response, conf = post(ctx, "zoneConfigsFind", {
    filter = { field = "zoneName", value = unfqdn(zone_name) },
    limit = 1,
    page = 1,
  })
  if not response then return nil, conf end
  if not response.ok then
    return nil, "httpnet find zone failed: " .. describe(response)
  end
  local data = decode(response, "find zone")
  if not data then return nil, "httpnet find zone returned invalid data" end
  if not api_ok(data, response) then
    return nil, "httpnet find zone failed: " .. describe(response)
  end
  local zone_response = data.response
  if type(zone_response) ~= "table" or type(zone_response.data) ~= "table" or #zone_response.data == 0 then
    return nil, "httpnet zone not found: " .. unfqdn(zone_name)
  end
  local zone = zone_response.data[1]
  if type(zone) ~= "table" then
    return nil, "httpnet zone config is invalid"
  end
  zone.name = unfqdn(zone_name)
  return zone, conf
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local conf, conf_err = settings(ctx)
  if not conf then return nil, conf_err end

  local challenge = lactssl.record.get(ctx)
  local zone_name = conf.zone_name
  if zone_name == "" then zone_name = find_zone(challenge.fqdn) end

  local zone, zone_err = zone_config(ctx, zone_name)
  if not zone then return nil, zone_err end

  local response, post_err = post(ctx, "zoneUpdate", {
    zoneConfig = zone,
    recordsToAdd = lactssl.json.array({
      {
        type = "TXT",
        name = unfqdn(challenge.fqdn),
        content = challenge.value,
        ttl = ttl,
      },
    }),
  })
  if not response then return nil, post_err end
  if not response.ok then
    return nil, "httpnet add record failed: " .. describe(response)
  end
  local data = decode(response, "add record")
  if not data then return nil, "httpnet add record returned invalid data" end
  if not api_ok(data, response) then
    return nil, "httpnet add record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local conf, conf_err = settings(ctx)
  if not conf then return nil, conf_err end

  local challenge = lactssl.record.get(ctx)
  local zone_name = conf.zone_name
  if zone_name == "" then zone_name = find_zone(challenge.fqdn) end

  local zone, zone_err = zone_config(ctx, zone_name)
  if not zone then
    if zone_err and string.find(string.lower(zone_err), "not found", 1, true) then return true end
    return nil, zone_err
  end

  local response, post_err = post(ctx, "zoneUpdate", {
    zoneConfig = zone,
    recordsToDelete = lactssl.json.array({
      {
        type = "TXT",
        name = unfqdn(challenge.fqdn),
        content = '"' .. challenge.value .. '"',
      },
    }),
  })
  if not response then return nil, post_err end
  if response.status == 404 then return true end

  local data = decode(response, "delete record")
  if not response.ok or (type(data) == "table" and not api_ok(data, response)) then
    local message = describe(response)
    local lower = string.lower(message)
    if string.find(lower, "not found", 1, true)
      or string.find(lower, "does not exist", 1, true)
      or string.find(lower, "unknown record", 1, true) then
      return true
    end
    return nil, "httpnet delete record failed: " .. message
  end
  return true
end

return plugin
