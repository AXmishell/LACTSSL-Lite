-- lactssl-plugin-files: {"i18n.json":"6cb703d46848ec5236213c18d22d0793cf2066773c5acc07564fcd800c1ab5c2","plugin.json":"a288150a4c0ec0b6e55d43e809ad0d9cc690a27dd5a9e76405ab4a2248c00814"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "internetbs",
  name = "internet.bs",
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
            key = "internet_bs_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "internet_bs_password",
            label = "",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "internetbs",
        name = "internet.bs",
      },
    },
  },
}

local base_url = "https://api.internet.bs"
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

local function settings(ctx)
  local config = ctx.config or {}
  local api_key = lactssl.cfg.string(config, "internet_bs_api_key", "")
  local password = lactssl.cfg.string(config, "internet_bs_password", "")
  if api_key == "" or password == "" then
    return nil, "internet.bs api key and password are required"
  end
  return { api_key = api_key, password = password }
end

local function call(ctx, action, params)
  local conf, conf_err = settings(ctx)
  if not conf then return nil, conf_err end
  local form = {
    apiKey = conf.api_key,
    password = conf.password,
    ResponseFormat = "JSON",
  }
  for key, value in pairs(params or {}) do form[key] = value end

  local response, err = lactssl.http.request({
    method = "POST",
    url = base_url .. "/Domain/DnsRecord/" .. action,
    headers = {
      ["Accept"] = "application/json",
      ["Content-Type"] = "application/x-www-form-urlencoded",
    },
    form = form,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  return response, conf
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "internet.bs " .. action .. " returned invalid JSON"
  end
  return data
end

local function status_of(data)
  return string.upper(tostring((data and data.status) or ""))
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local conf, conf_err = settings(ctx)
  if not conf then return nil, conf_err end

  local challenge = lactssl.record.get(ctx)
  local response, err = call(ctx, "Add", {
    fullrecordname = unfqdn(challenge.fqdn),
    type = "TXT",
    value = challenge.value,
    ttl = ttl,
  })
  if not response then return nil, err end
  if not response.ok then
    return nil, "internet.bs add record failed: " .. describe(response)
  end
  local data = decode(response, "add record")
  if not data then return nil, "internet.bs add record returned invalid data" end
  local status = status_of(data)
  if status ~= "SUCCESS" then
    return nil, "internet.bs add record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local conf, conf_err = settings(ctx)
  if not conf then return nil, conf_err end

  local challenge = lactssl.record.get(ctx)
  local zone = find_zone(challenge.fqdn)
  local sub = subdomain(challenge.fqdn, zone)
  local fqdn = string.lower(unfqdn(challenge.fqdn))

  local listed = false
  local list_response, list_err = call(ctx, "List", {
    Domain = unfqdn(zone),
    FilterType = "TXT",
  })
  if not list_response then return nil, list_err end
  if list_response.ok then
    local data = decode(list_response, "list records")
    if data and status_of(data) == "SUCCESS" then
      listed = true
      local records = data.records
      if type(records) == "table" then
        local found = false
        for _, record in ipairs(records) do
          if type(record) == "table" then
            local name = string.lower(unfqdn(tostring(record.name or "")))
            local value = tostring(record.value or "")
            if (name == fqdn or name == sub)
              and (value == challenge.value or value == '"' .. challenge.value .. '"') then
              found = true
              break
            end
          end
        end
        if not found then return true end
      end
    end
  end

  local response, err = call(ctx, "Remove", {
    fullrecordname = unfqdn(challenge.fqdn),
    type = "TXT",
    value = challenge.value,
    ttl = ttl,
  })
  if not response then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "internet.bs remove record failed: " .. describe(response)
  end
  local data = decode(response, "remove record")
  if not data then return nil, "internet.bs remove record returned invalid data" end
  local status = status_of(data)
  if status == "SUCCESS" or status == "PENDING" then return true end
  if listed == false then
    -- List 不可用时不把 “记录不存在” 当成硬失败。
    local message = string.lower(tostring(data.message or "") .. " " .. describe(response))
    if string.find(message, "not found", 1, true)
      or string.find(message, "does not exist", 1, true)
      or string.find(message, "no such", 1, true) then
      return true
    end
  end
  return nil, "internet.bs remove record failed: " .. describe(response)
end

return plugin
