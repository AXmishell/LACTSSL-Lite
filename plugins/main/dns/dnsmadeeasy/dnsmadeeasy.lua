-- lactssl-plugin-files: {"i18n.json":"819071c4e2e17ffed75d32ce51bb2082dfac94a8a51a20b9ff669fd578aa8b19","plugin.json":"984a2f6295231ea1e374d218d03d0842178b61abb063cdccdae172236a4e8f63"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "dnsmadeeasy",
  name = "DNS Made Easy",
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
            type = "text",
          },
          {
            key = "api_secret",
            label = "",
            label_key = "meta.field.api_secret.label",
            required = true,
            type = "password",
          },
          {
            default = "false",
            help_key = "meta.field.sandbox.help",
            key = "sandbox",
            label = "",
            label_key = "meta.field.sandbox.label",
            options = {
              {
                label = "",
                label_key = "meta.field.boolean.false",
                value = "false",
              },
              {
                label = "",
                label_key = "meta.field.boolean.true",
                value = "true",
              },
            },
            type = "select",
          },
        },
        id = "dnsmadeeasy",
        name = "DNS Made Easy",
      },
    },
  },
}

local function trim_dot(value)
  return (string.gsub(lactssl.util.trim(value or ""), "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function candidates(fqdn)
  local labels = {}
  for label in string.gmatch(trim_dot(fqdn), "[^.]+") do labels[#labels + 1] = label end
  local names = {}
  for i = 1, #labels - 1 do
    names[#names + 1] = table.concat(labels, ".", i, #labels)
  end
  return names
end

local function base_url(ctx)
  if lactssl.cfg.bool(ctx.config or {}, "sandbox") then
    return "https://api.sandbox.dnsmadeeasy.com/V2.0"
  end
  return "https://api.dnsmadeeasy.com/V2.0"
end

local function signed_headers(ctx, json)
  local apiKey = lactssl.cfg.string(ctx.config or {}, "api_key", "")
  local secret = lactssl.cfg.string(ctx.config or {}, "api_secret", "")
  if apiKey == "" or secret == "" then return nil, "dnsmadeeasy API key and secret are required" end
  local timestamp = lactssl.time.format_utc(lactssl.time.now(), "Mon, 02 Jan 2006 15:04:05 MST")
  local value = {
    ["x-dnsme-apiKey"] = apiKey,
    ["x-dnsme-requestDate"] = timestamp,
    ["x-dnsme-hmac"] = lactssl.crypto.hmac_sha1(secret, timestamp),
    ["Accept"] = "application/json",
  }
  if json then value["Content-Type"] = "application/json" end
  return value
end

local function request_json(ctx, method, path, payload)
  local headers, headerErr = signed_headers(ctx, payload ~= nil)
  if headerErr then return nil, headerErr end
  local response, err = lactssl.http.request({
    method = method,
    url = base_url(ctx) .. path,
    headers = headers,
    json = payload,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local data = nil
  if (response.body or "") ~= "" then
    local decoded = lactssl.json.decode(response.body)
    if type(decoded) == "table" then data = decoded end
  end
  if not response.ok then
    return nil, "dnsmadeeasy API " .. tostring(response.status) .. ": "
      .. string.sub(response.body or "", 1, 300)
  end
  return data or {}
end

local function find_domain(ctx, fqdn)
  local headers, headerErr = signed_headers(ctx, false)
  if headerErr then return nil, headerErr end
  local lastErr = nil
  for _, name in ipairs(candidates(fqdn)) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = base_url(ctx) .. "/dns/managed/name?domainname=" .. lactssl.encoding.url_encode(name),
      headers = headers,
      timeout_ms = 30000,
    })
    if err then
      lastErr = err
    elseif response.ok then
      local data = lactssl.json.decode(response.body or "")
      if type(data) == "table" and data.id ~= nil then return data end
    elseif response.status == 401 or response.status == 403 then
      return nil, "dnsmadeeasy authentication failed: " .. string.sub(response.body or "", 1, 200)
    else
      lastErr = "dnsmadeeasy domain not found: " .. name
    end
  end
  return nil, lastErr or ("dnsmadeeasy domain not found for " .. fqdn)
end

local function change(ctx, clear)
  local challenge = lactssl.record.get(ctx)
  local fqdn = trim_dot(challenge.fqdn)
  local domain, err = find_domain(ctx, fqdn)
  if err then return nil, err end
  local domainID = tostring(domain.id or "")
  local zoneName = trim_dot(domain.name or "")
  if domainID == "" then return nil, "dnsmadeeasy domain has no id" end
  if zoneName == "" or lower(fqdn) == lower(zoneName) then
    return nil, "dnsmadeeasy challenge FQDN must be inside a zone"
  end
  local name = string.sub(fqdn, 1, #fqdn - #zoneName - 1)
  local recordsPath = "/dns/managed/" .. domainID .. "/records"

  if clear then
    local data, listErr = request_json(ctx, "GET", recordsPath
      .. "?recordName=" .. lactssl.encoding.url_encode(name) .. "&type=TXT")
    if listErr then return nil, listErr end
    local records = data.data
    if type(records) ~= "table" or #records == 0 then return true end
    local lastErr = nil
    for _, record in ipairs(records) do
      local sourceID = record.sourceId
      if sourceID == nil or tonumber(sourceID) == 0 then sourceID = domainID end
      local recordID = tostring(record.id or "")
      if recordID ~= "" then
        local _, deleteErr = request_json(ctx, "DELETE",
          "/dns/managed/" .. tostring(sourceID) .. "/records/" .. recordID)
        if deleteErr then lastErr = deleteErr end
      end
    end
    if lastErr then return nil, lastErr end
    return true
  end

  local _, createErr = request_json(ctx, "POST", recordsPath, {
    type = "TXT",
    name = name,
    value = challenge.value,
    ttl = 120,
  })
  if createErr then return nil, createErr end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, true) end

return plugin
