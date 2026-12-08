-- lactssl-plugin-files: {"i18n.json":"8caadb5e05da1356207060b05fb570167af5897b3ab21a0abab992f43ed698fe","plugin.json":"d14bb677c4c7bce0062560cf280aa2e7ec049c08238c041216911b5261bbc164"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "netcup",
  name = "Netcup (Legacy API)",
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
            key = "netcup_customer_number",
            label = "Customer Number",
            required = true,
            type = "text",
          },
          {
            key = "netcup_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "netcup_api_password",
            label = "API Password",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "netcup",
        name = "Netcup (Legacy API)",
      },
    },
  },
}

local base_url = "https://ccp.netcup.net/run/webservice/servers/endpoint.php?JSON"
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
  return "HTTP " .. tostring(response and response.status or 0) .. " " .. lactssl.util.truncate_utf8(text, 300)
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
  local suffix = "." .. target
  if string.sub(name, -#suffix) ~= suffix then
    return nil, name .. " is not a subdomain of " .. target
  end
  local value = string.sub(name, 1, #name - #suffix)
  if value == "" then return "@" end
  return value
end

local function credentials(ctx)
  local cfg = ctx.config or {}
  local customer = lactssl.cfg.string(cfg, "netcup_customer_number", "")
  local key = lactssl.cfg.string(cfg, "netcup_api_key", "")
  local password = lactssl.cfg.string(cfg, "netcup_api_password", "")
  if customer == "" or key == "" or password == "" then
    return nil, "netcup: netcup_customer_number, netcup_api_key and netcup_api_password are required"
  end
  return { customer = customer, key = key, password = password }
end

local function call(creds, action, param)
  local response, err = lactssl.http.request({
    method = "POST",
    url = base_url,
    headers = { ["Accept"] = "application/json" },
    json = { action = action, param = param },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "netcup: " .. action .. " failed: " .. describe(response) end
  local data, decodeErr = lactssl.json.decode(response.body or "")
  if decodeErr or type(data) ~= "table" then
    return nil, "netcup: " .. action .. " returned invalid JSON"
  end
  if tostring(data.status) ~= "success" then
    return nil, "netcup: " .. action .. " failed: [status=" .. tostring(data.status)
      .. ", statuscode=" .. tostring(data.statuscode)
      .. ", short=" .. tostring(data.shortmessage)
      .. ", long=" .. tostring(data.longmessage) .. "]"
  end
  return data.responsedata or {}
end

local function login(creds)
  local data, err = call(creds, "login", {
    customernumber = creds.customer,
    apikey = creds.key,
    apipassword = creds.password,
    clientrequestid = "",
  })
  if not data then return nil, err end
  local session = data.apisessionid
  if session == nil or tostring(session) == "" then return nil, "netcup: login returned no session id" end
  return tostring(session)
end

local function logout(creds, session)
  if session == nil or session == "" then return end
  local ok, err = call(creds, "logout", {
    customernumber = creds.customer,
    apikey = creds.key,
    apisessionid = session,
    clientrequestid = "",
  })
  if not ok and err then
    lactssl.log.warn("netcup: logout failed: " .. tostring(err))
  end
end

local function get_records(creds, session, zone)
  local data, err = call(creds, "infoDnsRecords", {
    domainname = zone,
    customernumber = creds.customer,
    apikey = creds.key,
    apisessionid = session,
    clientrequestid = "",
  })
  if not data then return nil, err end
  return data.dnsrecords or {}
end

local function update_records(creds, session, zone, records)
  local data, err = call(creds, "updateDnsRecords", {
    domainname = zone,
    customernumber = creds.customer,
    apikey = creds.key,
    apisessionid = session,
    clientrequestid = "",
    dnsrecordset = { dnsrecords = records },
  })
  if not data then return nil, err end
  return true
end

local function wire_record(record)
  local out = {
    hostname = record.hostname,
    type = record.type,
    destination = record.destination,
  }
  if record.id ~= nil and tostring(record.id) ~= "" then out.id = tostring(record.id) end
  if record.priority ~= nil and tostring(record.priority) ~= "" then out.priority = tostring(record.priority) end
  if record.state ~= nil and tostring(record.state) ~= "" then out.state = tostring(record.state) end
  if record.deleterecord == true then out.deleterecord = true end
  return out
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local creds, credErr = credentials(ctx)
  if not creds then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)
  local host, subErr = subdomain(fqdn, zone)
  if not host then return nil, "netcup: " .. subErr end

  local session, loginErr = login(creds)
  if not session then return nil, loginErr end

  local result, message = true, nil
  local records, recordsErr = get_records(creds, session, zone)
  if not records then
    lactssl.log.info("netcup: no existing records for " .. zone .. ": " .. tostring(recordsErr))
    records = {}
  end
  local wire = {}
  for _, record in ipairs(records) do wire[#wire + 1] = wire_record(record) end
  wire[#wire + 1] = {
    hostname = host,
    type = "TXT",
    destination = challenge.value,
  }
  local ok, updateErr = update_records(creds, session, zone, wire)
  if not ok then
    result = nil
    message = "netcup: failed to add TXT record: " .. tostring(updateErr)
  end

  logout(creds, session)
  return result, message
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local creds, credErr = credentials(ctx)
  if not creds then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)

  local session, loginErr = login(creds)
  if not session then return nil, loginErr end

  local result, message = true, nil
  local records, recordsErr = get_records(creds, session, zone)
  if not records then
    result = nil
    message = "netcup: failed to list records: " .. tostring(recordsErr)
  else
    local found = nil
    for _, record in ipairs(records) do
      if string.upper(tostring(record.type or "")) == "TXT"
        and tostring(record.destination or "") == challenge.value then
        found = record
        break
      end
    end
    if found then
      local wire = wire_record(found)
      wire.deleterecord = true
      local ok, updateErr = update_records(creds, session, zone, { wire })
      if not ok then
        result = nil
        message = "netcup: failed to delete TXT record: " .. tostring(updateErr)
      end
    else
      lactssl.log.debug("netcup: no TXT record matched " .. fqdn)
    end
  end

  logout(creds, session)
  return result, message
end

return plugin
