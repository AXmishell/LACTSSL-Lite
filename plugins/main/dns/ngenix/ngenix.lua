-- lactssl-plugin-files: {"i18n.json":"e580ba1ab682ca7fb63cbcf544ffb25145b184814de18f53ae64cd53d687efe5","plugin.json":"ed92c53868f870d59651c42598b7be4c77d4a8de799cf395e2c80f577980d0f5"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "ngenix",
  name = "Ngenix",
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
            key = "ngenix_username",
            label = "Username",
            required = true,
            type = "text",
          },
          {
            key = "ngenix_token",
            label = "API token",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "ngenix_customer_id",
            label = "Customer ID",
            required = true,
            type = "text",
          },
        },
        id = "ngenix",
        name = "Ngenix",
      },
    },
  },
}

local base_url = "https://api.ngenix.net/api/v3"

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

local function credentials(ctx)
  local cfg = ctx.config or {}
  local username = lactssl.cfg.string(cfg, "ngenix_username", "")
  local token = lactssl.cfg.string(cfg, "ngenix_token", "")
  local customer = lactssl.cfg.string(cfg, "ngenix_customer_id", "")
  if username == "" or token == "" or customer == "" then
    return nil, "ngenix: ngenix_username, ngenix_token and ngenix_customer_id are required"
  end
  return { username = username, token = token, customer = customer }
end

local function request(ctx, method, path, options)
  local creds, err = credentials(ctx)
  if not creds then return nil, err end
  options = options or {}
  options.method = method
  options.url = base_url .. path
  options.headers = {
    ["Accept"] = "application/json",
    ["Authorization"] = lactssl.util.basic_auth(creds.username .. "/token", creds.token),
  }
  options.timeout_ms = options.timeout_ms or 30000
  return lactssl.http.request(options)
end

local function find_zone(ctx, fqdn)
  local creds, credErr = credentials(ctx)
  if not creds then return nil, credErr end

  local response, err = request(ctx, "GET", "/dns-zone", {
    query = { customerId = creds.customer },
  })
  if err then return nil, err end
  if not response.ok then return nil, "ngenix: list DNS zones failed: " .. describe(response) end

  local data = lactssl.json.decode(response.body or "")
  if type(data) ~= "table" or type(data.elements) ~= "table" then
    return nil, "ngenix: invalid zones response"
  end

  local by_name = {}
  for _, zone in ipairs(data.elements) do
    by_name[lower(unfqdn(tostring(zone.name or "")))] = zone
  end

  local labels = labels_of(lower(unfqdn(fqdn)))
  for index = 1, #labels do
    local candidate = table.concat(labels, ".", index, #labels)
    local zone = by_name[candidate]
    if zone ~= nil then return zone end
  end
  return nil, "ngenix: could not find zone for " .. fqdn
end

local function subdomain(fqdn, zone)
  local name = lower(unfqdn(fqdn))
  local target = lower(unfqdn(zone))
  if name == target then return "@" end
  local suffix = "." .. target
  if string.sub(name, -#suffix) ~= suffix then
    return nil, name .. " is not a subdomain of " .. target
  end
  return string.sub(name, 1, #name - #suffix)
end

local function get_zone(ctx, id)
  local response, err = request(ctx, "GET", "/dns-zone/" .. lactssl.encoding.url_path_escape(tostring(id)))
  if err then return nil, err end
  if not response.ok then return nil, "ngenix: get DNS zone failed: " .. describe(response) end
  local data = lactssl.json.decode(response.body or "")
  if type(data) ~= "table" then return nil, "ngenix: invalid DNS zone response" end
  return data
end

local function update_zone(ctx, id, zone, records)
  local response, err = request(ctx, "PATCH", "/dns-zone/" .. lactssl.encoding.url_path_escape(tostring(id)), {
    json = {
      records = records,
      comment = zone.comment,
      dnssec = zone.dnssec,
    },
  })
  if err then return nil, err end
  if not response.ok then return nil, "ngenix: update DNS zone failed: " .. describe(response) end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)

  local view, zoneErr = find_zone(ctx, fqdn)
  if not view then return nil, zoneErr end
  local zone, getErr = get_zone(ctx, view.id)
  if not zone then return nil, getErr end

  local name, subErr = subdomain(fqdn, view.name)
  if not name then return nil, "ngenix: " .. subErr end

  local records = zone.records or {}
  records[#records + 1] = { name = name, type = "TXT", data = challenge.value }

  local ok, updateErr = update_zone(ctx, view.id, zone, records)
  if not ok then return nil, updateErr end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)

  local view, zoneErr = find_zone(ctx, fqdn)
  if not view then
    local text = lower(tostring(zoneErr))
    if string.find(text, "could not find zone", 1, true) then return true end
    return nil, zoneErr
  end
  local zone, getErr = get_zone(ctx, view.id)
  if not zone then return nil, getErr end

  local name, subErr = subdomain(fqdn, view.name)
  if not name then
    local text = lower(tostring(subErr))
    if string.find(text, "not a subdomain", 1, true) then return true end
    return nil, "ngenix: " .. subErr
  end

  local kept = {}
  local removed = 0
  for _, record in ipairs(zone.records or {}) do
    if tostring(record.type or "") == "TXT"
      and tostring(record.name or "") == name
      and tostring(record.data or "") == challenge.value then
      removed = removed + 1
    else
      kept[#kept + 1] = record
    end
  end

  if removed > 0 then
    local ok, updateErr = update_zone(ctx, view.id, zone, kept)
    if not ok then return nil, updateErr end
  end
  return true
end

return plugin
