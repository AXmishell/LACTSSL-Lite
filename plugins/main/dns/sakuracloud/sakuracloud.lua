-- lactssl-plugin-files: {"i18n.json":"9ac5da20fc810d2565ee3ab4a37252d7928e9425537fddee3a8a26539a6735b9","plugin.json":"d03918a87d55764ef3ce69ac14ab3f94a886e9e620b61273b9764487925ad0c5"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "sakuracloud",
  name = "SakuraCloud DNS",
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
            key = "sakuracloud_access_token",
            label = "",
            label_key = "meta.field.token.label",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "sakuracloud_access_token_secret",
            label = "Token Secret",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "sakuracloud",
        name = "SakuraCloud DNS",
      },
    },
  },
}

local base_url = "https://secure.sakura.ad.jp/cloud/zone/is1a/api/cloud/1.1"
local ttl = 120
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

local function authorization(ctx)
  local cfg = ctx.config or {}
  local token = lactssl.cfg.string(cfg, "sakuracloud_access_token", "")
  local secret = lactssl.cfg.string(cfg, "sakuracloud_access_token_secret", "")
  if token == "" then return nil, "sakuracloud access token is required" end
  if secret == "" then return nil, "sakuracloud access token secret is required" end
  return lactssl.util.basic_auth(token, secret)
end

local function call(ctx, method, url, payload)
  local auth, authErr = authorization(ctx)
  if not auth then return nil, authErr end

  local request = {
    method = method,
    url = url,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = auth,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then
    request.headers["Content-Type"] = "application/json"
    request.json = payload
  end
  return lactssl.http.request(request)
end

local function find_zone_item(ctx, zone)
  local filter = '{"Filter":{"Name":["' .. zone .. '"],"Provider.Class":["dns"]},"From":0,"Count":100}'
  local response, err = call(ctx, "GET",
    base_url .. "/commonserviceitem?" .. lactssl.encoding.url_encode(filter), nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "sakuracloud list zones failed: " .. describe(response)
  end

  local data = lactssl.json.decode(response.body or "")
  if type(data) ~= "table" or type(data.CommonServiceItem) ~= "table" then
    return nil, "sakuracloud zone not found: " .. zone
  end

  local target = lower(unfqdn(zone))
  for _, item in ipairs(data.CommonServiceItem) do
    if type(item) == "table" and lower(unfqdn(tostring(item.Name or ""))) == target and item.ID ~= nil then
      return item
    end
  end
  return nil, "sakuracloud zone not found: " .. zone
end

local function settings_of(item)
  local settings = item.Settings
  if type(settings) ~= "table" then settings = {} end
  local dns = settings.DNS
  if type(dns) ~= "table" then dns = {} end
  settings.DNS = dns
  if type(dns.ResourceRecordSets) ~= "table" then dns.ResourceRecordSets = {} end
  return settings, dns.ResourceRecordSets
end

local function save_settings(ctx, item, records)
  local settings = settings_of(item)
  settings.DNS.ResourceRecordSets = records

  local response, err = call(ctx, "PUT",
    base_url .. "/commonserviceitem/" .. lactssl.encoding.url_path_escape(tostring(item.ID)), {
      CommonServiceItem = {
        Settings = settings,
        SettingsHash = item.SettingsHash,
      },
    })
  if err then return nil, err end
  if not response.ok then
    return nil, "sakuracloud update settings failed: " .. describe(response)
  end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local auth, authErr = authorization(ctx)
  if not auth then return nil, authErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)

  local item, itemErr = find_zone_item(ctx, zone)
  if not item then return nil, itemErr end

  local name, subErr = subdomain(fqdn, zone)
  if not name then return nil, "sakuracloud: " .. subErr end

  local settings, records = settings_of(item)
  local updated = {}
  for _, record in ipairs(records) do updated[#updated + 1] = record end
  updated[#updated + 1] = { Name = name, Type = "TXT", RData = challenge.value, TTL = ttl }

  return save_settings(ctx, item, updated)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local auth, authErr = authorization(ctx)
  if not auth then return nil, authErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)

  local item, itemErr = find_zone_item(ctx, zone)
  if not item then
    if lactssl.util.contains(lower(tostring(itemErr)), "zone not found") then return true end
    return nil, itemErr
  end

  local name, subErr = subdomain(fqdn, zone)
  if not name then return nil, "sakuracloud: " .. subErr end

  local settings, records = settings_of(item)
  local updated = {}
  local removed = 0
  for _, record in ipairs(records) do
    if type(record) == "table"
      and tostring(record.Name or "") == name
      and string.upper(tostring(record.Type or "")) == "TXT"
      and tostring(record.RData or "") == challenge.value then
      removed = removed + 1
    else
      updated[#updated + 1] = record
    end
  end

  if removed == 0 then return true end
  return save_settings(ctx, item, updated)
end

return plugin
