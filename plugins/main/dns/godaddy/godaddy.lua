-- lactssl-plugin-files: {"i18n.json":"2980e22b0e6b80beb808bc5971f6eb621ec61077ff79f54777fcb907b9f9d8d5","icon.svg":"796a2af71b168ca9410eb5148f2ab39d2082c4c470c4b6822b46d2dfa4a21d12","plugin.json":"bffb57b2de9c9598d48842409b494c23186c9a3637986d7ba1e4b242857dd932"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "godaddy",
  name = "GoDaddy",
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
            type = "text",
          },
          {
            key = "api_secret",
            label = "",
            label_key = "meta.field.api_secret.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "godaddy",
        name = "GoDaddy",
      },
    },
  },
}

local BASE_URL = "https://api.godaddy.com"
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
    return nil, "godaddy " .. action .. " returned invalid JSON"
  end
  return data
end

local function credentials(ctx)
  local cfg = ctx.config or {}
  local key = lactssl.cfg.string(cfg, "api_key", "")
  local secret = lactssl.cfg.string(cfg, "api_secret", "")
  if key == "" or secret == "" then return nil, nil, "godaddy api key and api secret are required" end
  return key, secret
end

local function request(ctx, method, path, payload)
  local key, secret, err = credentials(ctx)
  if not key then return nil, err end
  local options = {
    method = method,
    url = BASE_URL .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "sso-key " .. key .. ":" .. secret,
    },
    timeout_ms = 30000,
  }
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

local function records_path(zone, sub)
  return "/v1/domains/" .. lactssl.encoding.url_path_escape(zone)
    .. "/records/TXT/" .. lactssl.encoding.url_path_escape(sub)
end

local function records_of(response, action)
  local data, err = decode(response, action)
  if not data then return nil, err end
  if type(data) ~= "table" then return {} end
  return data
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone = find_zone(challenge.fqdn)
  local sub = subdomain(challenge.fqdn, zone)
  local path = records_path(zone, sub)

  local existing, getErr = request(ctx, "GET", path, nil)
  if getErr then return nil, getErr end
  local current = {}
  if existing.status ~= 404 then
    if not existing.ok then
      return nil, "godaddy get txt records failed: " .. describe(existing)
    end
    local decoded, decodeErr = records_of(existing, "get txt records")
    if not decoded then return nil, decodeErr end
    current = decoded
  end

  local records = {}
  for _, record in ipairs(current) do
    if type(record) == "table" and trim(record.data or "") ~= "" then
      local recordData = tostring(record.data)
      if recordData == challenge.value or recordData == '"' .. challenge.value .. '"' then
        return true
      end
      records[#records + 1] = record
    end
  end
  records[#records + 1] = { type = "TXT", name = sub, data = challenge.value, ttl = TTL }

  local response, err = request(ctx, "PUT", path, lactssl.json.array(records))
  if err then return nil, err end
  if not response.ok then
    return nil, "godaddy add txt record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone = find_zone(challenge.fqdn)
  local sub = subdomain(challenge.fqdn, zone)
  local path = records_path(zone, sub)

  local existing, getErr = request(ctx, "GET", path, nil)
  if getErr then return nil, getErr end
  if existing.status == 404 then return true end
  if not existing.ok then
    return nil, "godaddy get txt records failed: " .. describe(existing)
  end
  local current, decodeErr = records_of(existing, "get txt records")
  if not current then return nil, decodeErr end

  local remaining = {}
  for _, record in ipairs(current) do
    if type(record) == "table" then
      local recordData = tostring(record.data or "")
      if trim(recordData) ~= ""
        and recordData ~= challenge.value and recordData ~= '"' .. challenge.value .. '"' then
        remaining[#remaining + 1] = record
      end
    end
  end

  local response, err
  if #remaining == 0 then
    response, err = request(ctx, "DELETE", path, nil)
  else
    response, err = request(ctx, "PUT", path, lactssl.json.array(remaining))
  end
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "godaddy remove txt record failed: " .. describe(response)
  end
  return true
end

return plugin
