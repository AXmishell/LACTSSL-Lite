-- lactssl-plugin-files: {"i18n.json":"4e159eea4222440336a19bd67798326d91f56db5f6bbcc16568ea89ffe5d30a8","plugin.json":"b6c8a1ad7d7086b48622c399b2ba0252cc2019b13e3059ba36b2bd2ffa87f4ae"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "euserv",
  name = "EUserv",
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
            key = "euserv_email",
            label = "The customer email address. You can also use the customer id instead.",
            required = true,
            type = "text",
          },
          {
            key = "euserv_password",
            label = "The customer account password.",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "euserv_order_id",
            label = "The order ID of the API contract that you want to use for this login session.",
            required = true,
            type = "text",
          },
        },
        id = "euserv",
        name = "EUserv",
      },
    },
  },
}

local BASE = "https://support.euserv.com"
local TTL = 120
local API_VERSION = "2.14.2-0"
local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://dns.google/resolve",
  "https://cloudflare-dns.com/dns-query",
}

local function trim(value) return lactssl.util.trim(tostring(value or "")) end
local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function suffix_ok(zone, fqdn)
  return zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone)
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
  return nil, "euserv: could not determine DNS zone for " .. name
end

local function relative_name(fqdn, zone)
  local name = strip_dot(fqdn)
  if name == zone then return "" end
  if lactssl.util.has_suffix(name, "." .. zone) then
    return string.sub(name, 1, #name - #zone - 1)
  end
  return name
end

local function present_value(field)
  if type(field) ~= "table" then return "" end
  return trim(field.value)
end

local function call(session, params)
  local query = { method = "json", lang_id = "2" }
  if session and session ~= "" then query.sess_id = session end
  for key, value in pairs(params or {}) do query[key] = value end

  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE,
    query = query,
    headers = { ["Accept"] = "application/json" },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "euserv: HTTP " .. tostring(response.status) .. " " ..
      lactssl.util.truncate_utf8(trim(response.body), 300)
  end

  local body = trim(response.body)
  if body == "" then return nil, "euserv: empty response" end
  local data, decode_err = lactssl.json.decode(body)
  if decode_err then return nil, "euserv: invalid response: " .. decode_err end
  if tostring(data.code) ~= "100" then
    return nil, "euserv: " .. tostring(data.code or "") .. ": " .. tostring(data.message or "")
  end
  if type(data.result) ~= "table" then return {} end
  return data.result
end

local function credentials(ctx)
  local cfg = ctx.config or {}
  local email = lactssl.cfg.string(cfg, "euserv_email", "")
  local password = lactssl.cfg.string(cfg, "euserv_password", "")
  local order_id = lactssl.cfg.string(cfg, "euserv_order_id", "")
  if email == "" or password == "" or order_id == "" then
    return nil, "euserv: euserv_email, euserv_password and euserv_order_id are required"
  end
  return { email = email, password = password, order_id = order_id }
end

local function login(creds)
  local session, err = call(nil, {})
  if not session then return nil, "euserv: session: " .. tostring(err) end
  local session_id = present_value(session.sess_id)
  if session_id == "" then return nil, "euserv: could not obtain a session id" end

  local result, login_err = call(session_id, {
    subaction = "login",
    email = creds.email,
    password = creds.password,
    ord_id = creds.order_id,
    api_version = API_VERSION,
  })
  if not result then return nil, "euserv: login: " .. tostring(login_err) end
  local logged_in = present_value(result.sess_id)
  if logged_in == "" then return nil, "euserv: login did not return a session id" end
  return logged_in
end

local function logout(session)
  if session and session ~= "" then
    call(session, { action = "logout" })
  end
end

local function choose_order(session, order_id)
  local ok, err = call(session, { subaction = "choose_order", ord_no = order_id })
  if not ok then return nil, "euserv: choose order: " .. tostring(err) end
  return true
end

local function find_domain_id(session, fqdn, zone)
  local result, err = call(session, {
    subaction = "kc2_domain_dns_get_records",
    dns_records_load_keyword = zone,
  })
  if not result then return nil, err end
  local domains = result.domains or {}

  for _, domain in ipairs(domains) do
    if present_value(domain.dom_domain) == zone then
      local id = present_value(domain.dom_id)
      if id ~= "" then return id end
    end
  end

  local labels = labels_of(strip_dot(fqdn))
  for index = 1, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    for _, domain in ipairs(domains) do
      if present_value(domain.dom_domain) == candidate then
        local id = present_value(domain.dom_id)
        if id ~= "" then return id end
      end
    end
  end
  return nil, "euserv: domain not found for " .. strip_dot(fqdn)
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local creds, err = credentials(ctx)
  if not creds then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(challenge.fqdn)
  if not zone then return nil, zone_err end
  local sub = relative_name(challenge.fqdn, zone)

  local session, login_err = login(creds)
  if not session then return nil, login_err end
  local ok, op_err = (function()
    local chosen, choose_err = choose_order(session, creds.order_id)
    if not chosen then return nil, choose_err end

    local domain_id, find_err = find_domain_id(session, challenge.fqdn, zone)
    if not domain_id then return nil, find_err end

    local result, set_err = call(session, {
      subaction = "kc2_domain_dns_set",
      dom_id = domain_id,
      subdomain = sub,
      type = "TXT",
      content = challenge.value,
      ttl = TTL,
    })
    if not result then return nil, "euserv: set record: " .. tostring(set_err) end
    return true
  end)()

  logout(session)
  if not ok then return nil, op_err end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local creds, err = credentials(ctx)
  if not creds then return nil, err end

  local challenge = lactssl.record.get(ctx)

  local session, login_err = login(creds)
  if not session then return nil, login_err end
  local ok, op_err = (function()
    local chosen, choose_err = choose_order(session, creds.order_id)
    if not chosen then return nil, choose_err end

    local result, list_err = call(session, {
      subaction = "kc2_domain_dns_get_records",
      dns_records_load_type = "TXT",
      dns_records_load_content = challenge.value,
    })
    if not result then return nil, list_err end

    local domains = result.domains or {}
    for _, domain in ipairs(domains) do
      local records = domain.dns_records or {}
      for _, record in ipairs(records) do
        local type_value = present_value(record.type)
        local content = present_value(record.content)
        local record_sub = present_value(record.subdomain)
        local record_name = present_value(record.name)
        local fqdn = strip_dot(challenge.fqdn)
        local name_ok = record_sub == "" and record_name == ""
          or record_sub ~= "" and (fqdn == record_sub or lactssl.util.has_suffix(fqdn, "." .. record_sub))
          or record_name ~= "" and (fqdn == strip_dot(record_name) or lactssl.util.has_suffix(strip_dot(record_name), fqdn))
        if string.upper(type_value) == "TXT" and content == challenge.value and name_ok then
          local record_id = present_value(record.id)
          if record_id ~= "" then
            local removed, remove_err = call(session, {
              subaction = "kc2_domain_dns_remove",
              dns_record_id = record_id,
            })
            if not removed then return nil, "euserv: remove record: " .. tostring(remove_err) end
            return true
          end
        end
      end
    end
    lactssl.log.debug("euserv: no matching TXT record for " .. strip_dot(challenge.fqdn))
    return true
  end)()

  logout(session)
  if not ok then return nil, op_err end
  return true
end

return plugin
