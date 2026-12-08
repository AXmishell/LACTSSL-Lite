-- lactssl-plugin-files: {"i18n.json":"5f9cb6791332fd72dee3102ee642b0ed9e3b331985bd3f60e4122f0ecc3e211f","plugin.json":"858532dfe5476b69f60e20ecd8ae6cf5855206759b034584b6610bbd497d4139"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "dynadot",
  name = "Dynadot",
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
            key = "dynadot_api_key",
            label = "API key",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "dynadot_api_secret",
            label = "API secret",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "dynadot",
        name = "Dynadot",
      },
    },
  },
}

local base_url = "https://api.dynadot.com"
local ttl = 300

-- 常见二级后缀，用于 DoH 不可用时的兜底区域推断。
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

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then
    return {}
  end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "dynadot " .. action .. " returned invalid JSON"
  end
  return data
end

local function api_error(data, response)
  local message = tostring((data and data.message) or "")
  if data and type(data.error) == "table" and data.error.description then
    message = message .. ": " .. tostring(data.error.description)
  end
  if message == "" then message = describe(response) end
  return message
end

local function api_ok(data, response)
  local code = tonumber(data and data.code or 0) or 0
  return response.ok and (code == 0 or code == 200)
end

-- 通过 Cloudflare DoH 查询 SOA，得到权威区域。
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
  local zone = doh_zone(fqdn)
  if zone then return zone end
  return guessed_zone(fqdn)
end

local function subdomain(fqdn, zone)
  local name = string.lower(unfqdn(fqdn))
  local suffix = "." .. string.lower(zone)
  if name:sub(-#suffix) == suffix then
    return string.sub(name, 1, #name - #suffix)
  end
  if name == string.lower(zone) then return "" end
  return nil, "dynadot record " .. unfqdn(fqdn) .. " is not inside zone " .. zone
end

local function call(ctx, method, zone, payload)
  local config = ctx.config or {}
  local key = lactssl.cfg.string(config, "dynadot_api_key", "")
  local secret = lactssl.cfg.string(config, "dynadot_api_secret", "")
  if key == "" or secret == "" then
    return nil, "dynadot api key and api secret are required"
  end

  local path = "/restful/v2/domains/" .. zone .. "/records"
  local body = lactssl.json.encode(payload)
  local to_sign = key .. "\n" .. path .. "\n" .. "\n" .. body
  local signature = lactssl.crypto.hmac_sha256_base64(secret, to_sign)

  return lactssl.http.request({
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. key,
      ["X-Signature"] = signature,
      ["Content-Type"] = "application/json",
    },
    body = body,
    timeout_ms = 30000,
  })
end

local function update(ctx, remove)
  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)
  local sub, subErr = subdomain(fqdn, zone)
  if not sub then return nil, subErr end

  local payload
  if remove then
    payload = {
      dns_sub_list = {
        { sub_host = sub, record_type = "txt", record_value1 = challenge.value },
      },
    }
  else
    payload = {
      dns_sub_list = {
        { sub_host = sub, record_type = "txt", record_value1 = challenge.value },
      },
      ttl = ttl,
      add_dns_to_current_setting = true,
    }
  end

  local response, err = call(ctx, remove and "DELETE" or "POST", zone, payload)
  if err then return nil, err end

  local data, decodeErr = decode(response, remove and "remove DNS" or "set DNS")
  if decodeErr then return nil, decodeErr end

  if not api_ok(data, response) then
    local message = api_error(data, response)
    local lower = string.lower(message)
    if remove and (response.status == 404
      or string.find(lower, "not found", 1, true)
      or string.find(lower, "not exist", 1, true)
      or string.find(lower, "no record", 1, true)) then
      return true
    end
    return nil, "dynadot " .. (remove and "remove" or "set") .. " DNS failed: " .. message
  end

  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  return update(ctx, false)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  return update(ctx, true)
end

return plugin
