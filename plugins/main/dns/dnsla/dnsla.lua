-- lactssl-plugin-files: {"i18n.json":"be1c8eaf09f0618469d1733e1684425902fcef5f2a2da51d75820f6ffdf6c317","plugin.json":"96f9e539c0d116a84e8f5e364716d9d0f8d715b22faac6f79e6d69cb11881151"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "dnsla",
  name = "dns.la",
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
            key = "dnsla_api_id",
            label = "API ID",
            required = true,
            type = "text",
          },
          {
            key = "dnsla_api_secret",
            label = "API secret",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "dnsla",
        name = "dns.la",
      },
    },
  },
}

local base_url = "https://api.dns.la"

local function trim_dot(value)
  return (string.gsub(lactssl.util.trim(value or ""), "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function suffix_match(fqdn, zone)
  fqdn = lower(trim_dot(fqdn))
  zone = lower(trim_dot(zone))
  return fqdn == zone or string.sub(fqdn, -#zone - 1) == "." .. zone
end

local function credentials(ctx)
  local apiID = lactssl.cfg.string(ctx.config or {}, "dnsla_api_id", "")
  local secret = lactssl.cfg.string(ctx.config or {}, "dnsla_api_secret", "")
  if apiID == "" or secret == "" then return nil, nil, "dnsla API ID and secret are required" end
  return apiID, secret
end

local function request_json(ctx, method, path, payload)
  local apiID, secret, err = credentials(ctx)
  if err then return nil, err end
  local response, httpErr = lactssl.http.request({
    method = method,
    url = base_url .. path,
    headers = {
      ["Authorization"] = lactssl.util.basic_auth(apiID, secret),
      ["Accept"] = "application/json",
      ["Content-Type"] = "application/json",
    },
    json = payload,
    timeout_ms = 30000,
  })
  if httpErr then return nil, httpErr end
  local data = nil
  if (response.body or "") ~= "" then
    local decoded = lactssl.json.decode(response.body)
    if type(decoded) == "table" then data = decoded end
  end
  if not response.ok then
    return nil, "dnsla API " .. tostring(response.status) .. ": "
      .. string.sub(response.body or "", 1, 300)
  end
  if data and data.code and tonumber(data.code) ~= 200 then
    return nil, "dnsla: " .. tostring(data.msg or "request failed")
      .. " (code=" .. tostring(data.code) .. ")"
  end
  return data or {}
end

local function list_domains(ctx)
  local domains = {}
  for page = 1, 20 do
    local data, err = request_json(ctx, "GET",
      "/api/domainList?pageIndex=" .. tostring(page) .. "&pageSize=100")
    if err then return nil, err end
    local results = (data.data or {}).results
    if type(results) ~= "table" then break end
    for _, item in ipairs(results) do domains[#domains + 1] = item end
    if #results < 100 then break end
  end
  return domains
end

local function domain_name(item)
  local value = item.domain
  if value == nil or value == "" then value = item.displayDomain end
  return trim_dot(value)
end

local function find_domain(ctx, fqdn)
  local domains, err = list_domains(ctx)
  if err then return nil, err end
  local best = nil
  local bestName = ""
  for _, domain in ipairs(domains) do
    local name = domain_name(domain)
    if suffix_match(fqdn, name) and (best == nil or #name > #bestName) then
      best = domain
      bestName = name
    end
  end
  if not best then return nil, "dnsla domain not found for " .. fqdn end
  return best
end

local function change(ctx, clear)
  local challenge = lactssl.record.get(ctx)
  local fqdn = trim_dot(challenge.fqdn)
  local domain, err = find_domain(ctx, fqdn)
  if err then return nil, err end
  local zoneName = domain_name(domain)
  local domainID = tostring(domain.id or "")
  if domainID == "" then return nil, "dnsla domain has no id" end
  if lower(fqdn) == lower(zoneName) then
    return nil, "dnsla challenge FQDN must be inside a zone"
  end
  local host = string.sub(fqdn, 1, #fqdn - #zoneName - 1)

  if clear then
    local data, listErr = request_json(ctx, "GET",
      "/api/recordList?pageIndex=1&pageSize=100&domainId="
        .. lactssl.encoding.url_encode(domainID)
        .. "&type=16&host=" .. lactssl.encoding.url_encode(host)
        .. "&data=" .. lactssl.encoding.url_encode(challenge.value))
    if listErr then return nil, listErr end
    local records = (data.data or {}).results
    if type(records) ~= "table" or #records == 0 then return true end
    local lastErr = nil
    for _, record in ipairs(records) do
      local _, deleteErr = request_json(ctx, "DELETE",
        "/api/record?id=" .. lactssl.encoding.url_encode(tostring(record.id)))
      if deleteErr then lastErr = deleteErr end
    end
    if lastErr then return nil, lastErr end
    return true
  end

  local _, createErr = request_json(ctx, "POST", "/api/record", {
    domainId = domainID,
    type = 16,
    host = host,
    data = challenge.value,
    ttl = 120,
  })
  if createErr then return nil, createErr end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, true) end

return plugin
