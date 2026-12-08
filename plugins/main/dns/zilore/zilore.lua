-- lactssl-plugin-files: {"i18n.json":"85859b02ad5a5bc3eae5c2c2deec4341b9ecec10ab4ff5c253541d36320640e3","plugin.json":"79cd2d88aaee9c6b805817f37da4a66d903582424718cd03f3adfb9dc9798528"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "zilore",
  name = "Zilore",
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
            key = "zilore_access_key",
            label = "Access key",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "zilore",
        name = "Zilore",
      },
    },
  },
}

local BASE_URL = "https://api.zilore.com/dns/v1"
local TTL = 120
local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://cloudflare-dns.com/dns-query",
}
local SECOND_LEVEL = {
  ["co.uk"] = true, ["org.uk"] = true, ["me.uk"] = true, ["ac.uk"] = true,
  ["com.au"] = true, ["net.au"] = true, ["org.au"] = true,
  ["co.jp"] = true, ["co.nz"] = true, ["co.za"] = true,
  ["com.cn"] = true, ["net.cn"] = true, ["org.cn"] = true, ["gov.cn"] = true,
  ["com.hk"] = true, ["com.tw"] = true, ["co.kr"] = true, ["com.sg"] = true,
  ["com.br"] = true, ["com.mx"] = true, ["com.tr"] = true, ["co.in"] = true,
  ["co.il"] = true, ["com.ar"] = true, ["com.pl"] = true, ["co.id"] = true,
  ["com.my"] = true, ["com.vn"] = true, ["co.th"] = true, ["com.ph"] = true,
}

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function lower(value)
  return string.lower(strip_dot(value))
end

local function describe(response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return body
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
          local owner = lower(record.name)
          if owner ~= "" then return owner end
        end
      end
    end
  end
  return nil
end

local function lookup_soa(name)
  for _, endpoint in ipairs(DOH_URLS) do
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

local function zone_is_suffix(zone, fqdn)
  return zone ~= "" and (zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone))
end

local function guessed_zone(fqdn)
  local labels = labels_of(lower(fqdn))
  if #labels <= 2 then return table.concat(labels, ".") end
  local last_two = labels[#labels - 1] .. "." .. labels[#labels]
  if SECOND_LEVEL[last_two] and #labels >= 3 then
    return labels[#labels - 2] .. "." .. last_two
  end
  return last_two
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
  local key = trim(lactssl.cfg.string((ctx and ctx.config) or {}, "zilore_access_key", ""))
  if key == "" then return nil, "zilore: zilore_access_key is required" end
  return key
end

-- Zilore 以带引号的字符串保存 TXT（与 lego 的 strconv.Quote 一致）。
local function quoted(value)
  return '"' .. value .. '"'
end

local function call(ctx, method, path, options)
  options = options or {}
  local key, keyErr = credentials(ctx)
  if not key then return nil, keyErr end

  return lactssl.http.request({
    method = method,
    url = BASE_URL .. path,
    query = options.query,
    form = options.form,
    headers = {
      ["Accept"] = "application/json",
      ["X-Auth-Key"] = key,
    },
    timeout_ms = 30000,
  })
end

local function decode(response, action)
  local data, err = lactssl.json.decode(response.body or "")
  if err or type(data) ~= "table" then
    return nil, "zilore: " .. action .. " returned invalid JSON"
  end
  return data
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)

  local response, err = call(ctx, "POST", "/domains/" .. lactssl.encoding.url_path_escape(zone) .. "/records", {
    form = {
      name = fqdn,
      type = "TXT",
      value = quoted(challenge.value),
      ttl = TTL,
    },
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "zilore: add record failed: " .. describe(response)
  end

  local data, decodeErr = decode(response, "add record")
  if not data then return nil, decodeErr end
  local record = data.response
  if type(record) ~= "table" or record.record_id == nil then
    return nil, "zilore: add record returned no record id"
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)
  local expected = quoted(challenge.value)

  local response, err = call(ctx, "GET", "/domains/" .. lactssl.encoding.url_path_escape(zone) .. "/records", {
    query = {
      search_text = fqdn,
      strict_search = "yes",
      search_record_type = "TXT",
      limit = 100,
    },
  })
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "zilore: list records failed: " .. describe(response)
  end

  local data, decodeErr = decode(response, "list records")
  if not data then return nil, decodeErr end
  local records = data.response
  if type(records) ~= "table" then return true end

  for _, record in ipairs(records) do
    if string.upper(tostring(record.record_type or "")) == "TXT"
      and tostring(record.record_name or "") == fqdn
      and tostring(record.record_value or "") == expected
      and record.record_id ~= nil then
      local del, delErr = call(ctx, "DELETE", "/domains/" .. lactssl.encoding.url_path_escape(zone) .. "/records", {
        query = { record_id = tostring(record.record_id) },
      })
      if delErr then return nil, delErr end
      if del.status ~= 404 and not del.ok then
        return nil, "zilore: delete record failed: " .. describe(del)
      end
    end
  end
  return true
end

return plugin
