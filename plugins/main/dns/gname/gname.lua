-- lactssl-plugin-files: {"i18n.json":"6a96d8a7835efb417951a4cc9b415dad2424e3f335767d7436112d3f9bb6c53e","plugin.json":"f153329f4e0476e3390f29b3e539e03237b9756a9f7fd7e6d044515c1eb7e988"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "gname",
  name = "Gname",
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
            key = "gname_app_id",
            label = "App ID",
            required = true,
            type = "text",
          },
          {
            key = "gname_app_key",
            label = "App key",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "gname",
        name = "Gname",
      },
    },
  },
}

local BASE_URL = "https://api.gname.com"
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
    return nil, "gname " .. action .. " returned invalid JSON"
  end
  return data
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

local function credentials(ctx)
  local cfg = ctx.config or {}
  local appID = lactssl.cfg.string(cfg, "gname_app_id", "")
  local appKey = lactssl.cfg.string(cfg, "gname_app_key", "")
  if appID == "" or appKey == "" then return nil, nil, "gname app id and app key are required" end
  return appID, appKey
end

local function request(ctx, path, params)
  local appID, appKey, err = credentials(ctx)
  if not appID then return nil, err end

  local values = {}
  for key, value in pairs(params or {}) do values[key] = tostring(value) end
  values.appid = appID
  values.gntime = tostring(lactssl.time.now())

  local encoded = lactssl.encoding.form_encode(values)
  values.gntoken = lactssl.util.upper(lactssl.crypto.md5(encoded .. appKey))
  local body = lactssl.encoding.form_encode(values)

  return lactssl.http.request({
    method = "POST",
    url = BASE_URL .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Content-Type"] = "application/x-www-form-urlencoded",
    },
    body = body,
    timeout_ms = 30000,
  })
end

local function check(data, response, action)
  if type(data) ~= "table" then return nil, "gname " .. action .. " returned invalid data" end
  local code = tonumber(data.code)
  if code ~= nil and code ~= 1 then
    return nil, "gname " .. action .. " failed: " .. tostring(data.msg or describe(response))
  end
  return data
end

local function records_of(data)
  if type(data) ~= "table" then return {} end
  local values = data.data
  if type(values) ~= "table" then return {} end
  local out = {}
  for _, record in ipairs(values) do
    if type(record) == "table" then out[#out + 1] = record end
  end
  return out
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone = find_zone(challenge.fqdn)
  local sub = subdomain(challenge.fqdn, zone)

  local response, err = request(ctx, "/api/resolution/add", {
    ym = zone,
    lx = "TXT",
    zj = sub,
    jlz = challenge.value,
    ttl = TTL,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "gname add record failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "add record")
  if not data then return nil, decodeErr end
  local checked, checkErr = check(data, response, "add record")
  if not checked then return nil, checkErr end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone = find_zone(challenge.fqdn)
  local sub = subdomain(challenge.fqdn, zone)

  local page = 1
  while page <= 10 do
    local response, err = request(ctx, "/api/resolution/list", {
      ym = zone,
      page = page,
      limit = 100,
    })
    if err then return nil, err end
    if response.status == 404 then return true end
    if not response.ok then
      return nil, "gname list records failed: " .. describe(response)
    end
    local data, decodeErr = decode(response, "list records")
    if not data then return nil, decodeErr end
    local checked, checkErr = check(data, response, "list records")
    if not checked then return nil, checkErr end

    local records = records_of(checked)
    for _, record in ipairs(records) do
      local recordValue = tostring(record.jxz or "")
      if string.upper(tostring(record.lx or "")) == "TXT"
        and lower(record.zjt or "") == sub
        and (recordValue == challenge.value or recordValue == '"' .. challenge.value .. '"')
        and trim(record.id or "") ~= "" then
        local deleted, deleteErr = request(ctx, "/api/resolution/delete", {
          ym = zone,
          jxid = record.id,
        })
        if deleteErr then return nil, deleteErr end
        if deleted.status ~= 404 and not deleted.ok then
          return nil, "gname delete record failed: " .. describe(deleted)
        end
        local deleteData = decode(deleted, "delete record")
        local deleteChecked, deleteCheckErr = check(deleteData or {}, deleted, "delete record")
        if not deleteChecked then return nil, deleteCheckErr end
        return true
      end
    end

    local total = tonumber(checked.count or 0) or 0
    local pageSize = tonumber(checked.pagesize or 0) or 0
    if #records == 0 or total == 0 or (pageSize > 0 and page * pageSize >= total) then break end
    page = page + 1
  end
  return true
end

return plugin
