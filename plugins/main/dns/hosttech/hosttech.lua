-- lactssl-plugin-files: {"i18n.json":"6662892ef9337bd3c7dadf864775821ba566e954340353224fccc4cc7e72f82b","plugin.json":"515e5c2ec1532ad18c5cfd703a5d76507d189c054ca3d3d9ec86d0339f2ecb38"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "hosttech",
  name = "hosttech",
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
            key = "hosttech_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "hosttech",
        name = "hosttech",
      },
    },
  },
}

local base_url = "https://api.ns1.hosttech.eu/api"
local ttl = 3600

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

local function subdomain(fqdn, zone)
  local name = string.lower(unfqdn(fqdn))
  local z = string.lower(unfqdn(zone))
  if name == z then return "@" end
  local suffix = "." .. z
  if name:sub(-#suffix) == suffix then return name:sub(1, #name - #suffix) end
  return name
end

local function api_key(ctx)
  return lactssl.cfg.string(ctx.config or {}, "hosttech_api_key", "")
end

local function request(ctx, method, path, payload)
  local key = api_key(ctx)
  if key == "" then return nil, "hosttech api key is required" end
  local options = {
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. key,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "hosttech " .. action .. " returned invalid JSON"
  end
  return data
end

local function zone_info(ctx, zone_name)
  local response, err = request(ctx, "GET",
    "/user/v1/zones/" .. lactssl.encoding.url_path_escape(unfqdn(zone_name)), nil)
  if err then return nil, err end
  if response.status == 404 then return nil, "hosttech zone not found: " .. unfqdn(zone_name) end
  if not response.ok then
    return nil, "hosttech get zone failed: " .. describe(response)
  end
  local data = decode(response, "get zone")
  if not data then return nil, "hosttech get zone returned invalid data" end
  local zone = data.data
  if type(zone) ~= "table" or zone.id == nil then
    return nil, "hosttech get zone returned no zone id"
  end
  return zone
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if api_key(ctx) == "" then return nil, "hosttech api key is required" end

  local challenge = lactssl.record.get(ctx)
  local zone_name = find_zone(challenge.fqdn)
  local zone, zone_err = zone_info(ctx, zone_name)
  if not zone then return nil, zone_err end

  local sub = subdomain(challenge.fqdn, zone_name)
  local zone_id = tostring(zone.id)

  local response, err = request(ctx, "POST",
    "/user/v1/zones/" .. lactssl.encoding.url_path_escape(zone_id) .. "/records", {
      type = "TXT",
      name = sub,
      text = challenge.value,
      ttl = ttl,
    })
  if err then return nil, err end
  if not response.ok then
    return nil, "hosttech add record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if api_key(ctx) == "" then return nil, "hosttech api key is required" end

  local challenge = lactssl.record.get(ctx)
  local zone_name = find_zone(challenge.fqdn)
  local zone, zone_err = zone_info(ctx, zone_name)
  if not zone then
    if zone_err and string.find(string.lower(zone_err), "not found", 1, true) then return true end
    return nil, zone_err
  end

  local sub = subdomain(challenge.fqdn, zone_name)
  local zone_id = tostring(zone.id)
  local zone_path = "/user/v1/zones/" .. lactssl.encoding.url_path_escape(zone_id)

  local response, err = request(ctx, "GET", zone_path .. "/records", nil)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "hosttech list records failed: " .. describe(response)
  end

  local data = decode(response, "list records")
  if not data then return nil, "hosttech list records returned invalid data" end
  local items = data.data
  if type(items) ~= "table" then return nil, "hosttech list records returned no data" end

  local record_id
  for _, record in ipairs(items) do
    local record_type = string.lower(tostring(record.type or ""))
    local record_name = string.lower(unfqdn(tostring(record.name or "")))
    local text = tostring(record.text or "")
    if record_type == "txt"
      and (record_name == sub or record_name == string.lower(unfqdn(challenge.fqdn)))
      and (text == challenge.value or text == '"' .. challenge.value .. '"') then
      record_id = record.id
      break
    end
  end
  if record_id == nil then return true end

  local deleted, deleteErr = request(ctx, "DELETE",
    zone_path .. "/records/" .. lactssl.encoding.url_path_escape(tostring(record_id)), nil)
  if deleteErr then return nil, deleteErr end
  if deleted.status == 404 then return true end
  if not deleted.ok then
    local message = describe(deleted)
    local lower = string.lower(message)
    if string.find(lower, "not found", 1, true) or string.find(lower, "does not exist", 1, true) then
      return true
    end
    return nil, "hosttech delete record failed: " .. message
  end
  return true
end

return plugin
