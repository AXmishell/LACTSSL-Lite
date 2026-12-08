-- lactssl-plugin-files: {"i18n.json":"226ce99bf9e51c654e64882b7b9bce8ee5c1ae3860096701bbcf3230a955f628","plugin.json":"fedadc9939a490e2303fce3e93575ad4703b2cb548ac99468e697c97cfbfd967"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "webnames",
  name = "webnames.ru DNS",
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
            key = "webnamesru_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "webnames",
        name = "webnames.ru DNS",
      },
    },
  },
}

local BASE_URL = "https://www.webnames.ru/scripts/json_domain_zone_manager.pl"
local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://cloudflare-dns.com/dns-query",
}
local SECOND_LEVEL = {
  ["co.uk"] = true, ["org.uk"] = true, ["me.uk"] = true,
  ["com.au"] = true, ["net.au"] = true, ["org.au"] = true,
  ["co.jp"] = true, ["co.nz"] = true, ["co.za"] = true,
  ["com.cn"] = true, ["net.cn"] = true, ["org.cn"] = true,
  ["com.hk"] = true, ["com.tw"] = true, ["co.kr"] = true,
  ["com.sg"] = true, ["com.br"] = true, ["com.mx"] = true,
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

local function subdomain_of(fqdn, zone)
  local suffix = "." .. zone
  if lactssl.util.has_suffix(fqdn, suffix) then
    return string.sub(fqdn, 1, #fqdn - #suffix)
  end
  return fqdn
end

local function api_key(ctx)
  local key = trim(lactssl.cfg.string((ctx and ctx.config) or {}, "webnamesru_api_key", ""))
  if key == "" then return nil, "webnames missing credentials: API key" end
  return key
end

local function call(ctx, action, zone, subdomain, value)
  local key, err = api_key(ctx)
  if not key then return nil, err end

  local response, requestErr = lactssl.http.request({
    method = "POST",
    url = BASE_URL,
    headers = { ["Accept"] = "application/json" },
    form = {
      apikey = key,
      domain = zone,
      type = "TXT",
      record = subdomain .. ":" .. value,
      action = action,
    },
    timeout_ms = 30000,
  })
  if requestErr then return nil, requestErr end
  if not response.ok then
    return nil, "webnames " .. action .. " failed: " .. describe(response)
  end

  local data = lactssl.json.decode(response.body or "")
  if type(data) ~= "table" then
    return nil, "webnames " .. action .. " returned invalid JSON: " .. describe(response)
  end
  if tostring(data.result or ""):upper() == "OK" then return true end

  local detail = data.details
  if type(detail) == "table" then
    detail = detail.message or detail.error or detail.result or ""
  end
  local message = trim(detail)

  if action == "delete" then
    local text = lower(message)
    if string.find(text, "not found", 1, true)
      or string.find(text, "not exist", 1, true)
      or string.find(text, "no such", 1, true) then
      return true
    end
  end

  return nil, "webnames " .. action .. " failed: " .. tostring(data.result or "error")
    .. (message ~= "" and (": " .. lactssl.util.truncate_utf8(message, 300)) or "")
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)
  local subdomain = subdomain_of(fqdn, zone)
  return call(ctx, "add", zone, subdomain, challenge.value)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)
  local subdomain = subdomain_of(fqdn, zone)
  return call(ctx, "delete", zone, subdomain, challenge.value)
end

return plugin
