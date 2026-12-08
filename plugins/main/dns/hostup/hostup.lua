-- lactssl-plugin-files: {"i18n.json":"7f0d8521759b54c289c13bab001646b05d2d2ff37da697ec884f7ee7f3e259e4","plugin.json":"c3e92cb7fb2e09e41b45ff56fd3e300d6751565c4301d102f19251ee87579bc3"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "hostup",
  name = "HostUp",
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
            key = "hostup_api_key",
            label = "API token (required scopes: read:dns, write:dns, read:domains)",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "hostup",
        name = "HostUp",
      },
    },
  },
}

local base_url = "https://cloud.hostup.se/api/v2"
local ttl = 120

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
  return lactssl.cfg.string(ctx.config or {}, "hostup_api_key", "")
end

local function request(ctx, method, path, payload, query)
  local key = api_key(ctx)
  if key == "" then return nil, "hostup api key is required" end
  local options = {
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. key,
    },
    timeout_ms = 30000,
  }
  if query then options.query = query end
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "hostup " .. action .. " returned invalid JSON"
  end
  return data
end

local function find_zone_id(ctx, zone_name)
  local response, err = request(ctx, "GET", "/dns-zones", nil, {
    name = unfqdn(zone_name),
    limit = "1000",
  })
  if err then return nil, err end
  if response.status == 404 then return nil, "hostup zone not found: " .. unfqdn(zone_name) end
  if not response.ok then
    return nil, "hostup list zones failed: " .. describe(response)
  end
  local data = decode(response, "list zones")
  if not data then return nil, "hostup list zones returned invalid data" end
  local zones = data.data
  if type(zones) ~= "table" then return nil, "hostup list zones returned no data" end
  if #zones ~= 1 then
    return nil, "hostup no zone or ambiguous name (count: " .. tostring(#zones) .. ") for " .. unfqdn(zone_name)
  end
  return zones[1]
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if api_key(ctx) == "" then return nil, "hostup api key is required" end

  local challenge = lactssl.record.get(ctx)
  local zone_name = find_zone(challenge.fqdn)
  local zone, zone_err = find_zone_id(ctx, zone_name)
  if not zone then return nil, zone_err end

  local sub = subdomain(challenge.fqdn, zone_name)
  local zone_id = tostring(zone.id)

  local response, err = request(ctx, "POST",
    "/dns-zones/" .. lactssl.encoding.url_path_escape(zone_id) .. "/records", {
      type = "TXT",
      name = sub,
      value = challenge.value,
      ttl = ttl,
    })
  if err then return nil, err end
  if not response.ok then
    return nil, "hostup create record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if api_key(ctx) == "" then return nil, "hostup api key is required" end

  local challenge = lactssl.record.get(ctx)
  local zone_name = find_zone(challenge.fqdn)
  local zone, zone_err = find_zone_id(ctx, zone_name)
  if not zone then
    -- 区域本身已不存在时没有可清理的记录。
    local lower = string.lower(zone_err or "")
    if string.find(lower, "not found", 1, true)
      or string.find(lower, "no zone or ambiguous name (count: 0)", 1, true) then
      return true
    end
    return nil, zone_err
  end

  local sub = subdomain(challenge.fqdn, zone_name)
  local zone_id = tostring(zone.id)
  local zone_path = "/dns-zones/" .. lactssl.encoding.url_path_escape(zone_id)

  local response, err = request(ctx, "GET", zone_path .. "/records", nil, {
    type = "TXT",
    name = unfqdn(challenge.fqdn),
  })
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "hostup list records failed: " .. describe(response)
  end

  local data = decode(response, "list records")
  if not data then return nil, "hostup list records returned invalid data" end
  local items = data.records
  if type(items) ~= "table" then return nil, "hostup list records returned no data" end

  for _, record in ipairs(items) do
    local record_type = string.lower(tostring(record.type or ""))
    local record_name = string.lower(unfqdn(tostring(record.name or "")))
    local value = tostring(record.value or "")
    if record_type == "txt"
      and (record_name == sub or record_name == string.lower(unfqdn(challenge.fqdn)))
      and (value == challenge.value or value == '"' .. challenge.value .. '"') then
      local deleted, deleteErr = request(ctx, "DELETE",
        zone_path .. "/records/" .. lactssl.encoding.url_path_escape(tostring(record.id)), nil)
      if deleteErr then return nil, deleteErr end
      if deleted.status == 404 then return true end
      if not deleted.ok then
        local message = describe(deleted)
        local lower = string.lower(message)
        if string.find(lower, "not found", 1, true) or string.find(lower, "does not exist", 1, true) then
          return true
        end
        return nil, "hostup delete record failed: " .. message
      end
      return true
    end
  end
  return true
end

return plugin
