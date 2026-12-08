-- lactssl-plugin-files: {"i18n.json":"242d7bdabc811de5594b673a6d089d0d8fe40acd6267c75f2eb950f207b3ce08","plugin.json":"bb0f5a7bbd507f9f069ed73d086cd0c29875ab9902fb64c4ae33c92ccbdda4e6"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "glesys",
  name = "GleSYS",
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
            key = "glesys_api_user",
            label = "",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "glesys_api_key",
            label = "Key",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "glesys",
        name = "GleSYS",
      },
    },
  },
}

local BASE_URL = "https://api.glesys.com"
local TTL = 60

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
    return nil, "glesys " .. action .. " returned invalid JSON"
  end
  return data
end

local function auth_header(ctx)
  local cfg = ctx.config or {}
  local user = lactssl.cfg.string(cfg, "glesys_api_user", "")
  local key = lactssl.cfg.string(cfg, "glesys_api_key", "")
  if user == "" or key == "" then return nil, "glesys api user and api key are required" end
  return "Basic " .. lactssl.encoding.base64_encode(user .. ":" .. key)
end

local function request(ctx, path, payload)
  local auth, err = auth_header(ctx)
  if not auth then return nil, err end
  return lactssl.http.request({
    method = "POST",
    url = BASE_URL .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = auth,
    },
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

local function find_zone(fqdn)
  return doh_zone(fqdn) or guessed_zone(fqdn)
end

local function subdomain(fqdn, zone)
  local name = lower(fqdn)
  local suffix = "." .. lower(zone)
  if string.sub(name, -#suffix) == suffix then
    return string.sub(name, 1, #name - #suffix)
  end
  return name
end

local function status_code(data)
  local response = data and data.response
  local status = response and response.status
  return tonumber(status and status.code or 0) or 0
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone = find_zone(challenge.fqdn)
  local sub = subdomain(challenge.fqdn, zone)

  local response, err = request(ctx, "/domain/addrecord", {
    domainname = zone,
    host = sub,
    type = "TXT",
    data = challenge.value,
    ttl = TTL,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "glesys add record failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "add record")
  if not data then return nil, decodeErr end
  local code = status_code(data)
  if code ~= 0 and code ~= 200 then
    return nil, "glesys add record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone = find_zone(challenge.fqdn)
  local sub = subdomain(challenge.fqdn, zone)

  local response, err = request(ctx, "/domain/listrecords", { domainname = zone })
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "glesys list records failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list records")
  if not data then return nil, decodeErr end
  local code = status_code(data)
  if code == 404 then return true end
  if code ~= 0 and code ~= 200 then
    return nil, "glesys list records failed: " .. describe(response)
  end

  local records = data.response and data.response.records
  if type(records) ~= "table" then return true end

  for _, record in ipairs(records) do
    local recordData = tostring(record.data or "")
    if string.upper(tostring(record.type or "")) == "TXT"
      and lower(record.host or "") == sub
      and (recordData == challenge.value or recordData == '"' .. challenge.value .. '"') then
      local recordID = record.recordid
      if recordID ~= nil then
        local deleted, deleteErr = request(ctx, "/domain/deleterecord", {
          recordid = tonumber(recordID) or recordID,
        })
        if deleteErr then return nil, deleteErr end
        if deleted.status ~= 404 and not deleted.ok then
          return nil, "glesys delete record failed: " .. describe(deleted)
        end
        local deleteData = decode(deleted, "delete record")
        local deleteCode = status_code(deleteData or {})
        if deleteCode ~= 0 and deleteCode ~= 200 and deleteCode ~= 404 then
          return nil, "glesys delete record failed: " .. describe(deleted)
        end
      end
    end
  end
  return true
end

return plugin
