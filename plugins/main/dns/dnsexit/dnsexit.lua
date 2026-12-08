-- lactssl-plugin-files: {"i18n.json":"3ee02dbc1959c1535e80264862d11a84ff740ffd9eaf80c8dc2ee50d59b15eef","plugin.json":"9fbd7a590c6a5d8c99c6a70d5f18fc067288975bdee726efb1a36997421e0ee4"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "dnsexit",
  name = "DNSExit",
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
            key = "dnsexit_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            type = "password",
          },
        },
        id = "dnsexit",
        name = "DNSExit",
      },
    },
  },
}

local base_url = "https://api.dnsexit.com/dns/"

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

-- Resolve the authoritative zone through a public DNS-over-HTTPS SOA lookup.
local function lookup_soa(name)
  local response, err = lactssl.http.request({
    method = "GET",
    url = "https://cloudflare-dns.com/dns-query",
    query = { name = name, type = "SOA" },
    headers = { ["Accept"] = "application/dns-json" },
    timeout_ms = 15000,
  })
  if err or not response.ok then return nil end
  local data, decodeErr = lactssl.json.decode(response.body or "")
  if decodeErr or type(data) ~= "table" then return nil end
  local answers = data.Answer
  if type(answers) ~= "table" then return nil end
  for _, answer in ipairs(answers) do
    if tonumber(answer.type) == 6 and answer.name then
      return lower(trim_dot(answer.name))
    end
  end
  return nil
end

local function find_zone(fqdn)
  local zone = lookup_soa(fqdn)
  if zone then return zone end
  for _, name in ipairs(candidates(fqdn)) do
    zone = lookup_soa(name)
    if zone then return zone end
  end
  return nil, "dnsexit could not find zone for " .. fqdn
end

local function change(ctx, clear)
  local apiKey = lactssl.cfg.string(ctx.config or {}, "dnsexit_api_key", "")
  if apiKey == "" then return nil, "dnsexit API key is required" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = trim_dot(challenge.fqdn)
  local zone, err = find_zone(fqdn)
  if err then return nil, err end
  if lower(fqdn) == zone then
    return nil, "dnsexit challenge FQDN must be inside a zone"
  end
  local subdomain = string.sub(fqdn, 1, #fqdn - #zone - 1)
  local record = {
    type = "TXT",
    name = subdomain,
    content = challenge.value,
  }
  local payload = { domain = zone }
  if clear then
    payload["delete"] = { record }
  else
    record.ttl = 2
    payload.add = { record }
  end
  local response, httpErr = lactssl.http.request({
    method = "POST",
    url = base_url,
    headers = {
      ["apikey"] = apiKey,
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
  if clear and response.status == 404 then return true end
  if not response.ok then
    return nil, "dnsexit " .. (clear and "delete" or "add") .. " record failed: "
      .. string.sub(response.body or "", 1, 300)
  end
  if data and data.code and tonumber(data.code) ~= 0 then
    return nil, "dnsexit: " .. tostring(data.message or "request failed")
      .. " (code=" .. tostring(data.code) .. ")"
  end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, true) end

return plugin
