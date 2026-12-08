-- lactssl-plugin-files: {"i18n.json":"5679e45e2e64fa636f65bedfe59c69a5d46fbe75a41516e32dd2f0fcea41e561","plugin.json":"51afed7f805a00b5c62a0ef926196f8b9816a09504777ba19eba7344f576297e"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "dinahosting",
  name = "Dinahosting",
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
            key = "dinahosting_username",
            label = "Username",
            required = true,
            type = "text",
          },
          {
            key = "dinahosting_password",
            label = "Password",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "dinahosting",
        name = "Dinahosting",
      },
    },
  },
}

local ENDPOINT = "https://dinahosting.com/special/api.php"
local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://dns.google/resolve",
  "https://cloudflare-dns.com/dns-query",
}

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return string.gsub(trim(value), "%.$", "")
end

local function fail(prefix, response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  return nil, prefix .. ": HTTP " .. tostring(response and response.status or 0) .. " " .. body
end

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do labels[#labels + 1] = label end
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
      query = { name = name, type = "SOA" },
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
  return nil, "could not determine zone for " .. fqdn
end

local function command_response_ok(response)
  if response.body and trim(response.body) ~= "" then
    local data = lactssl.json.decode(response.body)
    if type(data) == "table" and data.responseCode ~= nil and tonumber(data.responseCode) ~= nil
      and tonumber(data.responseCode) ~= 0 then
      return nil, "dinahosting API error: " .. tostring(data.responseCode)
    end
  end
  return true
end

local function update(ctx, cleanup)
  local username = lactssl.cfg.string(ctx.config or {}, "dinahosting_username", "")
  local password = lactssl.cfg.string(ctx.config or {}, "dinahosting_password", "")
  if username == "" or password == "" then
    return nil, "dinahosting username and password are required"
  end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(fqdn)
  if not zone then return nil, zoneErr end

  local hostname = fqdn
  if fqdn ~= zone then hostname = string.sub(fqdn, 1, #fqdn - #zone - 1) end

  local response, err = lactssl.http.request({
    method = "GET",
    url = ENDPOINT,
    query = {
      AUTH_USER = username,
      AUTH_PWD = password,
      responseType = "Json",
      command = cleanup and "Domain_Zone_DeleteTypeTXT" or "Domain_Zone_AddTypeTXT",
      domain = zone,
      hostname = hostname,
      value = challenge.value,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return fail(cleanup and "dinahosting delete record failed" or "dinahosting add record failed", response)
  end
  local ok, apiErr = command_response_ok(response)
  if not ok then return nil, apiErr end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return update(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return update(ctx, true) end

return plugin
