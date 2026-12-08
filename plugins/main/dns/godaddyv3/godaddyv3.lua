-- lactssl-plugin-files: {"i18n.json":"f8f268e3ee12729244788862d6b3a6365f9637be2b27377df8cb3eb071d8aeb9","plugin.json":"b56bb12a5b41f7e32d3479a0c3f8256efdf990b37ab52e96b931505703e3740a"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "godaddyv3",
  name = "Go Daddy (v3)",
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
            key = "godaddyv3_personal_access_token",
            label = "Personal Access Token (PAT)",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "godaddyv3",
        name = "Go Daddy (v3)",
      },
    },
  },
}

local BASE_URL = "https://api.godaddy.com/v3"
local TTL = 600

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
    return nil, "godaddyv3 " .. action .. " returned invalid JSON"
  end
  return data
end

local function token(ctx)
  local value = lactssl.cfg.string(ctx.config or {}, "godaddyv3_personal_access_token", "")
  if value == "" then return nil, "godaddyv3 personal access token is required" end
  return value
end

local function request(ctx, method, path, payload, query)
  local accessToken, err = token(ctx)
  if not accessToken then return nil, err end
  local options = {
    method = method,
    url = BASE_URL .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. accessToken,
    },
    timeout_ms = 30000,
  }
  if query ~= nil then options.query = query end
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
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

local function records_path(zone)
  return "/domains/zones/" .. lactssl.encoding.url_path_escape(zone) .. "/dns-records"
end

local function items_of(data)
  if type(data) ~= "table" then return {} end
  local values = data
  if type(data.items) == "table" then values = data.items end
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

  local response, err = request(ctx, "POST", records_path(zone), {
    name = sub,
    type = "TXT",
    data = challenge.value,
    ttl = TTL,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "godaddyv3 create record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone = find_zone(challenge.fqdn)
  local sub = subdomain(challenge.fqdn, zone)
  local path = records_path(zone)

  local response, err = request(ctx, "GET", path, nil, { name = sub, type = "TXT" })
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "godaddyv3 list records failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list records")
  if not data then return nil, decodeErr end

  for _, record in ipairs(items_of(data)) do
    local recordData = tostring(record.data or "")
    if string.upper(tostring(record.type or "")) == "TXT"
      and (recordData == challenge.value or recordData == '"' .. challenge.value .. '"')
      and trim(record.recordId or "") ~= "" then
      local deleted, deleteErr = request(ctx, "DELETE",
        path .. "/" .. lactssl.encoding.url_path_escape(tostring(record.recordId)), nil)
      if deleteErr then return nil, deleteErr end
      if deleted.status == 404 or deleted.ok then return true end
      local message = string.lower(describe(deleted))
      if string.find(message, "not found", 1, true) or string.find(message, "does not exist", 1, true) then
        return true
      end
      return nil, "godaddyv3 delete record failed: " .. describe(deleted)
    end
  end
  return true
end

return plugin
