-- lactssl-plugin-files: {"i18n.json":"48ab053ff9f702309f065dd6183c45392796e6492e4368e1ee0eaa6b2dbc0912","plugin.json":"410fc6d77e1709a68bab9143f82777082a9b436792e0f97e0b1cd2ccd8c669bc"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "todaynic",
  name = "TodayNIC",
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
            key = "todaynic_auth_user_id",
            label = "Auth User ID",
            required = true,
            type = "text",
          },
          {
            key = "todaynic_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "todaynic",
        name = "TodayNIC",
      },
    },
  },
}

local BASE_URL = "https://todapi.now.cn:2443"
local TTL = "600"

local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://dns.google/resolve",
  "https://cloudflare-dns.com/dns-query",
}

local function trim(value) return lactssl.util.trim(tostring(value or "")) end

local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end

local function lower(value) return string.lower(tostring(value or "")) end

local function describe(response)
  return "HTTP " .. tostring((response and response.status) or 0) .. " "
    .. lactssl.util.truncate_utf8(trim((response and response.body) or ""), 300)
end

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function suffix_ok(zone, name)
  return zone == name or lactssl.util.has_suffix(name, "." .. zone)
end

local function soa_name(data)
  for _, key in ipairs({ "Answer", "Authority" }) do
    local records = data[key]
    if type(records) == "table" then
      for _, record in ipairs(records) do
        if tonumber(record.type) == 6 and type(record.name) == "string" then
          return strip_dot(record.name)
        end
      end
    end
  end
  return nil
end

local function lookup_soa(name)
  for _, url in ipairs(DOH_URLS) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = url,
      query = { name = name, type = "SOA" },
      headers = { ["Accept"] = "application/dns-json" },
      timeout_ms = 8000,
    })
    if not err and response.ok then
      local data = lactssl.json.decode(response.body)
      if type(data) == "table" then
        local owner = soa_name(data)
        if owner and owner ~= "" then return owner end
      end
    end
  end
  return nil
end

local function find_zone(fqdn)
  local name = strip_dot(fqdn)
  local owner = lookup_soa(name)
  if owner and suffix_ok(owner, name) then return owner end
  local labels = labels_of(name)
  for index = 2, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    owner = lookup_soa(candidate)
    if owner and suffix_ok(owner, candidate) then return owner end
  end
  if #labels >= 2 then
    return table.concat(labels, ".", #labels - 1, #labels)
  end
  return nil, "todaynic: could not determine DNS zone for " .. name
end

local function relative_name(fqdn, zone)
  local name = strip_dot(fqdn)
  if name == zone then return "" end
  if lactssl.util.has_suffix(name, "." .. zone) then
    return string.sub(name, 1, #name - #zone - 1)
  end
  return name
end

local function credentials(ctx)
  local cfg = ctx.config or {}
  local user = lactssl.cfg.string(cfg, "todaynic_auth_user_id", "")
  local key = lactssl.cfg.string(cfg, "todaynic_api_key", "")
  if user == "" or key == "" then
    return nil, "todaynic auth user id and api key are required"
  end
  return { user = user, key = key }
end

local function request(creds, path, query)
  local params = {}
  if type(query) == "table" then
    for key, value in pairs(query) do params[key] = value end
  end
  params["auth-userid"] = creds.user
  params["api-key"] = creds.key
  return lactssl.http.request({
    method = "GET",
    url = BASE_URL .. path,
    query = params,
    headers = { ["Accept"] = "application/json" },
    timeout_ms = 30000,
  })
end

local function record_list(data)
  if type(data) ~= "table" then return nil end
  for _, key in ipairs({ "Data", "data", "records", "Records", "list" }) do
    if type(data[key]) == "table" then return data[key] end
  end
  if data[1] ~= nil then return data end
  return nil
end

local function record_field(record, names)
  for _, name in ipairs(names) do
    local value = record[name]
    if value ~= nil and value ~= "" then return value end
  end
  return nil
end

local function find_record_id(creds, zone, host, value)
  local attempts = {
    { path = "/api/dns/DescribeRecordIndex", query = { Domain = zone, Host = host, Type = "TXT" } },
    { path = "/api/dns/get-domain-records.json", query = { Domain = zone } },
  }
  for _, attempt in ipairs(attempts) do
    local response, err = request(creds, attempt.path, attempt.query)
    if not err and response.ok then
      local data = lactssl.json.decode(trim(response.body))
      local records = record_list(data)
      if records then
        for _, record in ipairs(records) do
          if type(record) == "table" then
            local id = record_field(record, { "Id", "ID", "id", "RecordId", "record_id" })
            local itemValue = record_field(record, { "Value", "value" })
            local itemType = record_field(record, { "Type", "type" })
            if id and itemValue == value and (itemType == nil or lower(itemType) == "txt") then
              return id
            end
          end
        end
      end
    end
  end
  return nil
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local creds, credsErr = credentials(ctx)
  if not creds then return nil, credsErr end

  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then return nil, zoneErr end

  local host = relative_name(challenge.fqdn, zone)
  if host == "" then return nil, "todaynic: could not extract subdomain for " .. challenge.fqdn end

  local response, err = request(creds, "/api/dns/add-domain-record.json", {
    Domain = zone,
    Host = host,
    Type = "TXT",
    Value = challenge.value,
    Ttl = TTL,
  })
  if err then return nil, err end

  local data = lactssl.json.decode(trim((response and response.body) or ""))
  if not response.ok then
    if type(data) == "table" and type(data.error) == "string" then
      if lactssl.util.contains(lower(data.error), "repeat") then
        lactssl.log.debug("todaynic: TXT record already present for " .. challenge.fqdn)
        return true
      end
      return nil, "todaynic add record failed: " .. tostring(data.error)
    end
    return nil, "todaynic add record failed: " .. describe(response)
  end
  if type(data) == "table" and type(data.error) == "string" and data.error ~= "" then
    if lactssl.util.contains(lower(data.error), "repeat") then return true end
    return nil, "todaynic add record failed: " .. tostring(data.error)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local creds, credsErr = credentials(ctx)
  if not creds then return nil, credsErr end

  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then
    lactssl.log.debug("todaynic: skip cleanup, cannot determine zone: " .. tostring(zoneErr))
    return true
  end

  local host = relative_name(challenge.fqdn, zone)
  local recordID = find_record_id(creds, zone, host, challenge.value)
  if not recordID then
    lactssl.log.debug("todaynic: no matching TXT record found for " .. challenge.fqdn)
    return true
  end

  local response, err = request(creds, "/api/dns/delete-domain-record.json", { Id = tostring(recordID) })
  if err then return nil, err end
  if response.status == 404 then return true end

  local data = lactssl.json.decode(trim((response and response.body) or ""))
  if not response.ok then
    if type(data) == "table" and type(data.error) == "string" then
      local message = lower(data.error)
      if lactssl.util.contains(message, "not found") or lactssl.util.contains(message, "not exist") then
        return true
      end
      return nil, "todaynic delete record failed: " .. tostring(data.error)
    end
    return nil, "todaynic delete record failed: " .. describe(response)
  end
  return true
end

return plugin
