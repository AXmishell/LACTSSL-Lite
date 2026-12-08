-- lactssl-plugin-files: {"i18n.json":"e4290e07fbf19d9b51f4a012ec74a852c39107bbafcbd6c1f2294bcd46988a90","plugin.json":"bffca119037b7a4a5ec7a4a7844b3b4af02b307309cd6eabe083747e1dee9e7a"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "ucloud",
  name = "UCloud",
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
            key = "ucloud_public_key",
            label = "Public Key",
            secret = true,
            type = "password",
          },
          {
            key = "ucloud_private_key",
            label = "Private Key",
            secret = true,
            type = "password",
          },
          {
            key = "ucloud_region",
            label = "",
            label_key = "meta.field.region.label",
            type = "text",
          },
          {
            key = "ucloud_project_id",
            label = "Project ID",
            type = "text",
          },
        },
        id = "ucloud",
        name = "UCloud",
      },
    },
  },
}

local base_url = "https://api.ucloud.cn"
local ttl = 600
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
          local owner = lower(tostring(record.name))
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
  local labels = labels_of(lower(fqdn))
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
  if owner and zone_is_suffix(owner, fqdn) then return true, owner end
  local labels = labels_of(fqdn)
  for index = 2, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    owner = lookup_soa(candidate)
    if owner and zone_is_suffix(owner, candidate) then return true, owner end
  end
  return true, guessed_zone(fqdn)
end

local function config_of(ctx)
  local cfg = (ctx and ctx.config) or {}
  return {
    public_key = trim(lactssl.cfg.string(cfg, "ucloud_public_key", "")),
    private_key = trim(lactssl.cfg.string(cfg, "ucloud_private_key", "")),
    region = trim(lactssl.cfg.string(cfg, "ucloud_region", "")),
    project_id = trim(lactssl.cfg.string(cfg, "ucloud_project_id", "")),
  }
end

local function validate(config)
  if config.public_key == "" then return nil, "ucloud public key is required" end
  if config.private_key == "" then return nil, "ucloud private key is required" end
  return true
end

local function signature(params, private_key)
  local keys = {}
  for key in pairs(params) do keys[#keys + 1] = key end
  table.sort(keys)

  local parts = {}
  for _, key in ipairs(keys) do
    parts[#parts + 1] = key .. tostring(params[key])
  end
  return lactssl.crypto.sha1(table.concat(parts) .. private_key)
end

local function call(config, action, extra)
  local params = {
    Action = action,
    PublicKey = config.public_key,
  }
  if config.region ~= "" then params.Region = config.region end
  if config.project_id ~= "" then params.ProjectId = config.project_id end
  for key, value in pairs(extra or {}) do params[key] = tostring(value) end
  params.Signature = signature(params, config.private_key)

  local response, err = lactssl.http.request({
    method = "POST",
    url = base_url,
    query = { Action = action },
    form = params,
    content_type = "application/x-www-form-urlencoded",
    timeout_ms = 30000,
  })
  if err then return nil, err end

  local data, decodeErr = lactssl.json.decode(response.body or "")
  if decodeErr or type(data) ~= "table" then
    return nil, "ucloud " .. action .. " returned invalid JSON: " .. describe(response)
  end

  local ret = tonumber(data.RetCode or -1)
  if ret ~= 0 then
    return nil, "ucloud " .. action .. " failed: " .. tostring(data.Message or ret)
  end
  return data.Data
end

local function query_records(config, zone)
  local data, err = call(config, "UdnrDomainDNSQuery", { Dn = zone })
  if err then return nil, err end
  if type(data) ~= "table" then return {} end
  return data
end

local function unquote(value)
  local text = trim(value)
  return (string.gsub(text, '^"(.*)"$', "%1"))
end

local function record_matches(record, fqdn, value)
  return string.upper(tostring(record.DnsType or "")) == "TXT"
    and lower(record.RecordName or "") == fqdn
    and unquote(record.Content or "") == value
end

local function is_missing(err)
  local text = string.lower(tostring(err or ""))
  return string.find(text, "not found", 1, true) ~= nil
    or string.find(text, "not exist", 1, true) ~= nil
    or string.find(text, "找不到", 1, true) ~= nil
    or string.find(text, "不存在", 1, true) ~= nil
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local _, zone = find_zone(fqdn)

  local existing, queryErr = query_records(config, zone)
  if queryErr and not is_missing(queryErr) then return nil, queryErr end
  for _, record in ipairs(existing or {}) do
    if record_matches(record, fqdn, challenge.value) then return true end
  end

  local _, err = call(config, "UdnrDomainDNSAdd", {
    Dn = zone,
    RecordName = fqdn,
    DnsType = "TXT",
    Content = challenge.value,
    TTL = tostring(ttl),
  })
  if err then return nil, err end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local _, zone = find_zone(fqdn)

  local records, queryErr = query_records(config, zone)
  if not records then
    if is_missing(queryErr) then
      lactssl.log.debug("ucloud: DNS zone already absent for " .. zone)
      return true
    end
    return nil, queryErr
  end

  local removed = 0
  for _, record in ipairs(records) do
    if record_matches(record, fqdn, challenge.value) then
      local _, err = call(config, "UdnrDeleteDnsRecord", {
        Dn = zone,
        RecordName = fqdn,
        DnsType = "TXT",
        Content = record.Content,
      })
      if err and not is_missing(err) then return nil, err end
      removed = removed + 1
    end
  end

  if removed == 0 then
    lactssl.log.debug("ucloud: no matching TXT record for " .. fqdn)
  end
  return true
end

return plugin
