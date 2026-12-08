-- lactssl-plugin-files: {"i18n.json":"f49a90b82a05829946a83c888a52cc73a94d306672388b4a975d13e7c72abaf6","plugin.json":"c1a35353575d24df288b166c310a1b9613f811658766c8dc38c55331de38403d"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "ovh",
  name = "OVH",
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
            key = "ovh_endpoint",
            label = "Endpoint",
            type = "text",
          },
          {
            key = "ovh_application_key",
            label = "Application Key",
            secret = true,
            type = "password",
          },
          {
            key = "ovh_application_secret",
            label = "Application Secret",
            secret = true,
            type = "password",
          },
          {
            key = "ovh_consumer_key",
            label = "Consumer Key",
            secret = true,
            type = "password",
          },
          {
            key = "ovh_access_token",
            label = "",
            label_key = "meta.field.token.label",
            secret = true,
            type = "password",
          },
          {
            key = "ovh_client_id",
            label = "Client ID",
            type = "text",
          },
          {
            key = "ovh_client_secret",
            label = "Client Secret",
            secret = true,
            type = "password",
          },
        },
        id = "ovh",
        name = "OVH",
      },
    },
  },
}

local ENDPOINTS = {
  ["ovh-eu"] = "https://eu.api.ovh.com/1.0",
  ["ovh-ca"] = "https://ca.api.ovh.com/1.0",
  ["ovh-us"] = "https://api.us.ovhcloud.com/1.0",
  ["kimsufi-eu"] = "https://eu.api.kimsufi.com/1.0",
  ["kimsufi-ca"] = "https://ca.api.kimsufi.com/1.0",
  ["soyoustart-eu"] = "https://eu.api.soyoustart.com/1.0",
  ["soyoustart-ca"] = "https://ca.api.soyoustart.com/1.0",
}
local TOKEN_URLS = {
  ["https://eu.api.ovh.com/1.0"] = "https://www.ovh.com/auth/oauth2/token",
  ["https://ca.api.ovh.com/1.0"] = "https://ca.ovh.com/auth/oauth2/token",
  ["https://api.us.ovhcloud.com/1.0"] = "https://us.ovhcloud.com/auth/oauth2/token",
}
local TTL = 120
local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://dns.google/resolve",
  "https://cloudflare-dns.com/dns-query",
}

local function trim(value) return lactssl.util.trim(tostring(value or "")) end
local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end
local function lower(value) return string.lower(tostring(value or "")) end
local function segment(value) return lactssl.encoding.url_path_escape(tostring(value)) end

local function fail(prefix, response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  return nil, prefix .. ": HTTP " .. tostring(response and response.status or 0) .. " " .. body
end

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(strip_dot(domain), "[^.]+") do labels[#labels + 1] = label end
  return labels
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
  for _, endpoint in ipairs(DOH_URLS) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = endpoint,
      query = { name = strip_dot(name) .. ".", type = "SOA" },
      headers = { ["Accept"] = "application/dns-json" },
      timeout_ms = 8000,
    })
    if not err and response.ok then
      local data = lactssl.json.decode(response.body)
      if type(data) == "table" then
        local owner = soa_name(data)
        if owner then return owner end
      end
    end
  end
  return nil
end

local function zone_is_suffix(zone, fqdn)
  return zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone)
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
  return nil, "could not determine zone for " .. strip_dot(fqdn)
end

local function subdomain(fqdn, zone)
  local name = strip_dot(fqdn)
  local zone_name = strip_dot(zone)
  if name == zone_name then return "" end
  local suffix = "." .. zone_name
  if string.sub(name, -#suffix) == suffix then
    return string.sub(name, 1, #name - #suffix)
  end
  return name
end

local function decode(response)
  local body = trim(response and response.body or "")
  if body == "" then return nil end
  local data = lactssl.json.decode(body)
  if type(data) ~= "table" then return nil end
  return data
end

local function auth_client(config)
  local endpoint = lactssl.cfg.string(config, "ovh_endpoint", "")
  if endpoint == "" then endpoint = "ovh-eu" end
  local base = ENDPOINTS[endpoint] or endpoint

  local appKey = lactssl.cfg.string(config, "ovh_application_key", "")
  local appSecret = lactssl.cfg.string(config, "ovh_application_secret", "")
  local consumerKey = lactssl.cfg.string(config, "ovh_consumer_key", "")
  local accessToken = lactssl.cfg.string(config, "ovh_access_token", "")
  local clientID = lactssl.cfg.string(config, "ovh_client_id", "")
  local clientSecret = lactssl.cfg.string(config, "ovh_client_secret", "")

  local hasApp = appKey ~= "" or appSecret ~= "" or consumerKey ~= ""
  local hasOAuth = clientID ~= "" or clientSecret ~= ""
  local count = 0
  if hasApp then count = count + 1 end
  if hasOAuth then count = count + 1 end
  if accessToken ~= "" then count = count + 1 end
  if count == 0 then
    return nil, "ovh requires application key credentials, an oauth2 client or an access token"
  end
  if count > 1 then
    return nil, "ovh can not use multiple authentication systems at the same time"
  end

  local client = { base = base, mode = "none" }
  if hasApp then
    if appKey == "" or appSecret == "" or consumerKey == "" then
      return nil, "ovh application key, application secret and consumer key are required"
    end
    client.mode = "app"
    client.appKey = appKey
    client.appSecret = appSecret
    client.consumerKey = consumerKey

    local response, err = lactssl.http.request({
      method = "GET",
      url = base .. "/auth/time",
      headers = { ["Accept"] = "application/json" },
      timeout_ms = 15000,
    })
    if err then return nil, err end
    if not response.ok then return fail("ovh auth time failed", response) end
    local stamp = tonumber(trim(response.body))
    client.timestamp = tostring(stamp or lactssl.time.now())
  elseif hasOAuth then
    if clientID == "" or clientSecret == "" then
      return nil, "ovh client id and client secret are required"
    end
    local tokenURL = TOKEN_URLS[base]
    if not tokenURL then
      return nil, "ovh oauth2 is not supported for endpoint " .. endpoint
    end
    local response, err = lactssl.http.request({
      method = "POST",
      url = tokenURL,
      headers = {
        ["Accept"] = "application/json",
        ["Authorization"] = lactssl.util.basic_auth(clientID, clientSecret),
      },
      form = { grant_type = "client_credentials", scope = "all" },
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if not response.ok then return fail("ovh oauth2 login failed", response) end
    local data = decode(response)
    if not data or trim(data.access_token or "") == "" then
      return nil, "ovh oauth2 login did not return an access token"
    end
    client.mode = "bearer"
    client.token = trim(data.access_token)
  else
    client.mode = "bearer"
    client.token = accessToken
  end

  return client
end

local function request(client, method, path, payload)
  local body = ""
  if payload ~= nil then body = lactssl.json.encode(payload) end
  local target = client.base .. path
  local headers = { ["Accept"] = "application/json" }

  if client.mode == "app" then
    headers["X-Ovh-Application"] = client.appKey
    headers["X-Ovh-Timestamp"] = client.timestamp
    headers["X-Ovh-Consumer"] = client.consumerKey
    local signature = lactssl.crypto.sha1(client.appSecret .. "+" .. client.consumerKey .. "+"
      .. method .. "+" .. target .. "+" .. body .. "+" .. client.timestamp)
    headers["X-Ovh-Signature"] = "$1$" .. signature
  else
    headers["Authorization"] = "Bearer " .. client.token
  end

  local options = {
    method = method,
    url = target,
    headers = headers,
    timeout_ms = 30000,
  }
  if body ~= "" then
    options.body = body
    options.content_type = "application/json"
  end
  return lactssl.http.request(options)
end

local function unquote(value)
  local text = tostring(value or "")
  text = string.gsub(text, '^"', "")
  text = string.gsub(text, '"$', "")
  return text
end

local function refresh(client, zone)
  local response, err = request(client, "POST", "/domain/zone/" .. segment(zone) .. "/refresh", nil)
  if err then return nil, err end
  if not response.ok then return nil, nil end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local client, clientErr = auth_client(ctx.config or {})
  if not client then return nil, clientErr end

  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then return nil, zoneErr end
  local sub = subdomain(challenge.fqdn, zone)

  local response, err = request(client, "POST", "/domain/zone/" .. segment(zone) .. "/record", {
    fieldType = "TXT",
    subDomain = sub,
    target = challenge.value,
    ttl = TTL,
  })
  if err then return nil, err end
  if not response.ok then return fail("ovh create record failed", response) end

  local refreshed, refreshErr = refresh(client, zone)
  if refreshErr then return nil, refreshErr end
  if not refreshed then return nil, "ovh refresh zone failed" end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local client, clientErr = auth_client(ctx.config or {})
  if not client then return nil, clientErr end

  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then return nil, zoneErr end
  local sub = subdomain(challenge.fqdn, zone)
  local fqdn = strip_dot(challenge.fqdn)

  local response, err = request(client, "GET", "/domain/zone/" .. segment(zone)
    .. "/record?fieldType=TXT&subDomain=" .. lactssl.encoding.url_encode(sub), nil)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then return fail("ovh list records failed", response) end

  local ids = decode(response) or {}
  local deleted = 0
  for _, item in ipairs(ids) do
    local id = tostring(item)
    local recordResponse, recordErr = request(client, "GET",
      "/domain/zone/" .. segment(zone) .. "/record/" .. segment(id), nil)
    if recordErr then return nil, recordErr end
    if recordResponse.status == 404 then
      -- already gone
    elseif not recordResponse.ok then
      return fail("ovh get record failed", recordResponse)
    else
      local record = decode(recordResponse) or {}
      local target = tostring(record.target or "")
      if lower(record.fieldType or "") == "txt"
        and (target == challenge.value or unquote(target) == challenge.value)
        and (lower(record.subDomain or "") == lower(sub)
          or lower(strip_dot(record.subDomain or "")) == lower(fqdn)) then
        local deletedResponse, deleteErr = request(client, "DELETE",
          "/domain/zone/" .. segment(zone) .. "/record/" .. segment(id), nil)
        if deleteErr then return nil, deleteErr end
        if deletedResponse.status ~= 404 and not deletedResponse.ok then
          return fail("ovh delete record failed", deletedResponse)
        end
        deleted = deleted + 1
      end
    end
  end

  if deleted > 0 then
    local refreshed, refreshErr = refresh(client, zone)
    if refreshErr then return nil, refreshErr end
    if not refreshed then return nil, "ovh refresh zone failed" end
  end
  return true
end

return plugin
