-- lactssl-plugin-files: {"i18n.json":"357d7b50cfaabe737a9dcd78054a03f81d6db5e63b7b829e719c4a2c7e08f3dd","plugin.json":"d95100466522d4fb31c4bcef99a5a09f808b87819774c9c07d3febcd60820df8"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "regru",
  name = "reg.ru DNS",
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
            key = "regru_username",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "regru_password",
            label = "",
            label_key = "meta.field.password.label",
            secret = true,
            type = "password",
          },
          {
            key = "regru_tls_cert",
            label = "TLS Cert",
            type = "text",
          },
          {
            key = "regru_tls_key",
            label = "TLS Key",
            secret = true,
            type = "password",
          },
        },
        id = "regru",
        name = "reg.ru DNS",
      },
    },
  },
}

local base_url = "https://api.reg.ru/api/regru2/"
local ttl = 300
local doh_urls = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://cloudflare-dns.com/dns-query",
}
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

local function lower(value)
  return string.lower(value or "")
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

local function soa_name(data)
  for _, key in ipairs({ "Answer", "Authority" }) do
    local records = data[key]
    if type(records) == "table" then
      for _, record in ipairs(records) do
        if tonumber(record.type or 0) == 6 and record.name then
          local owner = lower(unfqdn(tostring(record.name)))
          if owner ~= "" then return owner end
        end
      end
    end
  end
  return nil
end

local function lookup_soa(name)
  for _, url in ipairs(doh_urls) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = url,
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

local function guessed_zone(fqdn)
  local labels = labels_of(lower(unfqdn(fqdn)))
  if #labels <= 2 then return table.concat(labels, ".") end
  local last_two = labels[#labels - 1] .. "." .. labels[#labels]
  if second_level[last_two] and #labels >= 3 then
    return labels[#labels - 2] .. "." .. last_two
  end
  return last_two
end

local function zone_is_suffix(zone, fqdn)
  return #labels_of(zone) >= 2 and (zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone))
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

local function subdomain(fqdn, zone)
  local name = lower(unfqdn(fqdn))
  local target = lower(unfqdn(zone))
  if name == target then
    return nil, "no subdomain because the domain and the zone are identical: " .. name
  end
  local suffix = "." .. target
  if string.sub(name, -#suffix) ~= suffix then
    return nil, name .. " is not a subdomain of " .. target
  end
  return string.sub(name, 1, #name - #suffix)
end

local function credentials(ctx)
  local cfg = ctx.config or {}
  local username = lactssl.cfg.string(cfg, "regru_username", "")
  local password = lactssl.cfg.string(cfg, "regru_password", "")
  if username == "" or password == "" then
    return nil, "regru username and password are required"
  end
  -- Lua 宿主不支持客户端证书，mtls 模式无法实现。
  if lactssl.cfg.string(cfg, "regru_tls_cert", "") ~= ""
    or lactssl.cfg.string(cfg, "regru_tls_key", "") ~= "" then
    return nil, "regru: client TLS certificate authentication is not supported by the Lua runtime"
  end
  return username, password
end

local function call(ctx, action, input)
  local username, password = credentials(ctx)
  if not username then return nil, password end

  local response, err = lactssl.http.request({
    method = "POST",
    url = base_url .. action,
    form = {
      username = username,
      password = password,
      input_data = lactssl.json.encode(input),
      input_format = "json",
    },
    headers = { ["Accept"] = "application/json" },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "regru " .. action .. " failed: " .. describe(response)
  end

  local data = lactssl.json.decode(response.body or "")
  if type(data) ~= "table" then
    return nil, "regru " .. action .. " returned invalid JSON"
  end
  return data
end

local function failure_text(data)
  local text = tostring(data.error_text or "")
  if type(data.answer) == "table" and type(data.answer.domains) == "table" then
    for _, domain in ipairs(data.answer.domains) do
      if tostring(domain.result or "") ~= "success" then
        if text == "" then text = tostring(domain.error_text or "") end
      end
    end
  end
  return text
end

local function is_success(data)
  if tostring(data.result or "") ~= "success" then return false end
  if type(data.answer) == "table" and type(data.answer.domains) == "table" then
    for _, domain in ipairs(data.answer.domains) do
      if tostring(domain.result or "") ~= "success" then return false end
    end
  end
  return true
end

local function not_found(data)
  local text = lower(failure_text(data)) .. " " .. lower(tostring(data.error_code or ""))
  return lactssl.util.contains(text, "not found")
    or lactssl.util.contains(text, "does not exist")
    or lactssl.util.contains(text, "не найден")
    or lactssl.util.contains(text, "не найдена")
    or lactssl.util.contains(text, "no such")
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local username, credErr = credentials(ctx)
  if not username then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)

  local name, subErr = subdomain(fqdn, zone)
  if not name then return nil, "regru: " .. subErr end

  local data, err = call(ctx, "zone/add_txt", {
    domains = { { dname = zone } },
    subdomain = name,
    text = challenge.value,
    output_content_type = "plain",
  })
  if not data then return nil, err end
  if not is_success(data) then
    return nil, "regru add record failed: " .. tostring(data.error_code or data.result or "")
      .. ": " .. failure_text(data)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local username, credErr = credentials(ctx)
  if not username then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)

  local name, subErr = subdomain(fqdn, zone)
  if not name then return nil, "regru: " .. subErr end

  local data, err = call(ctx, "zone/remove_record", {
    domains = { { dname = zone } },
    subdomain = name,
    content = challenge.value,
    record_type = "TXT",
    output_content_type = "plain",
  })
  if not data then return nil, err end
  if not is_success(data) then
    if not_found(data) then return true end
    return nil, "regru remove record failed: " .. tostring(data.error_code or data.result or "")
      .. ": " .. failure_text(data)
  end
  return true
end

return plugin
