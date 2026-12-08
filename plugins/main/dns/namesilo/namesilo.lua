-- lactssl-plugin-files: {"i18n.json":"10a8db5d4340a160db1a68b45ccee705896138abae75675a6cf9cb2807be8730","plugin.json":"541e6882ed13e5c31bbf487922c9dac68839faad36b341cdebc8b88129cba38f"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "namesilo",
  name = "Namesilo",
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
            secret = true,
            type = "password",
          },
        },
        id = "namesilo",
        name = "Namesilo",
      },
    },
  },
}

local base_url = "https://www.namesilo.com/api"
local ttl = 3600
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

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(text, 300)
end

local function xml_unescape(value)
  value = string.gsub(value or "", "&#x(%x+);", function(code)
    local number = tonumber(code, 16)
    if number then return string.char(number) end
    return ""
  end)
  value = string.gsub(value, "&#(%d+);", function(code)
    local number = tonumber(code)
    if number then return string.char(number) end
    return ""
  end)
  value = string.gsub(value, "&quot;", '"')
  value = string.gsub(value, "&apos;", "'")
  value = string.gsub(value, "&lt;", "<")
  value = string.gsub(value, "&gt;", ">")
  value = string.gsub(value, "&amp;", "&")
  return value
end

local function tag_value(body, tag)
  local value = string.match(body or "", "<" .. tag .. ">(.-)</" .. tag .. ">")
  if value then return lactssl.util.trim(xml_unescape(value)) end
  return nil
end

local function reply(body)
  return tag_value(body, "code"), tag_value(body, "detail") or ""
end

local function reply_ok(code)
  return code == "300" or code == "301" or code == "302"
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

local function check_credentials(ctx)
  if lactssl.cfg.string(ctx.config or {}, "api_key", "") == "" then
    return nil, "namesilo API key is required"
  end
  return true
end

local function call(ctx, operation, params)
  local apiKey = lactssl.cfg.string(ctx.config or {}, "api_key", "")
  if apiKey == "" then return nil, "namesilo API key is required" end

  local query = { version = "1", type = "xml", key = apiKey }
  for key, value in pairs(params or {}) do query[key] = value end

  local response, err = lactssl.http.request({
    method = "GET",
    url = base_url .. "/" .. operation,
    query = query,
    headers = { ["Accept"] = "text/xml" },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "namesilo " .. operation .. " failed: " .. describe(response)
  end

  local body = response.body or ""
  local code, detail = reply(body)
  if not reply_ok(code) then
    return nil, "namesilo " .. operation .. " failed: code " .. tostring(code) .. ", details: " .. detail
  end
  return body
end

local function parse_records(body)
  local records = {}
  for raw in string.gmatch(body or "", "<resource_record>(.-)</resource_record>") do
    records[#records + 1] = {
      id = tag_value(raw, "record_id"),
      type = tag_value(raw, "type"),
      host = tag_value(raw, "host"),
      value = tag_value(raw, "value"),
    }
  end
  return records
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)
  local host, subErr = subdomain(fqdn, zone)
  if not host then return nil, "namesilo: " .. subErr end

  local body, err = call(ctx, "dnsAddRecord", {
    domain = zone,
    rrtype = "TXT",
    rrhost = host,
    rrvalue = challenge.value,
    rrdistance = "0",
    rrttl = tostring(ttl),
  })
  if not body then return nil, err end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)
  local host, subErr = subdomain(fqdn, zone)
  if not host then return nil, "namesilo: " .. subErr end

  local body, err = call(ctx, "dnsListRecords", { domain = zone })
  if not body then return nil, err end

  for _, record in ipairs(parse_records(body)) do
    if string.upper(record.type or "") == "TXT"
      and record.value == challenge.value
      and (record.host == host or record.host == fqdn)
      and record.id ~= nil then
      local deleteBody, deleteErr = call(ctx, "dnsDeleteRecord", {
        domain = zone,
        rrid = record.id,
      })
      if not deleteBody then
        local text = lower(tostring(deleteErr))
        if string.find(text, "not found", 1, true)
          or string.find(text, "no record", 1, true)
          or string.find(text, "does not exist", 1, true) then
          return true
        end
        return nil, deleteErr
      end
      return true
    end
  end

  return true
end

return plugin
