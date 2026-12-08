-- lactssl-plugin-files: {"i18n.json":"7d045949b34ca26ff70221a014fc888c2df6027b9bcf416cc59889d10d835aab","icon.svg":"a381454d22f05a4e7034c3e869c99bcac9a6f915ccc00577ed131b604baed489","plugin.json":"f9e998a77135aadeb2c8a7ee82bf4c2f6e0f0392caee4e3f5279622f72c5c796"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "digitalocean",
  name = "DigitalOcean",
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
            key = "token",
            label = "",
            label_key = "meta.field.token.label",
            required = true,
            type = "password",
          },
        },
        id = "digitalocean",
        name = "DigitalOcean",
      },
    },
  },
}

local BASE_URL = "https://api.digitalocean.com"
local TTL = 30

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return string.gsub(trim(value), "%.$", "")
end

local function headers(token)
  return {
    ["Authorization"] = "Bearer " .. token,
    ["Accept"] = "application/json",
    ["Content-Type"] = "application/json",
  }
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

local function find_zone(token, fqdn)
  local labels = labels_of(fqdn)
  local lastErr
  for index = 1, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    local response, err = lactssl.http.request({
      method = "GET",
      url = BASE_URL .. "/v2/domains/" .. lactssl.encoding.url_path_escape(candidate),
      headers = headers(token),
      timeout_ms = 30000,
    })
    if err then
      lastErr = err
    elseif response.ok then
      return candidate
    elseif response.status ~= 404 then
      return nil, fail("digitalocean lookup zone failed", response)
    end
  end
  return nil, lastErr or ("digitalocean zone not found for " .. fqdn)
end

local function records_url(zone)
  return BASE_URL .. "/v2/domains/" .. lactssl.encoding.url_path_escape(zone) .. "/records"
end

local function update(ctx, cleanup)
  local token = lactssl.cfg.string(ctx.config or {}, "token", "")
  if token == "" then return nil, "digitalocean token is required" end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(token, fqdn)
  if not zone then return nil, zoneErr end

  if not cleanup then
    local response, err = lactssl.http.request({
      method = "POST",
      url = records_url(zone),
      headers = headers(token),
      json = { type = "TXT", name = challenge.fqdn, data = challenge.value, ttl = TTL },
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if not response.ok then return fail("digitalocean create record failed", response) end
    return true
  end

  local page = 1
  while page <= 20 do
    local response, err = lactssl.http.request({
      method = "GET",
      url = records_url(zone),
      headers = headers(token),
      query = { type = "TXT", per_page = "200", page = tostring(page) },
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if not response.ok then return fail("digitalocean list records failed", response) end

    local data, decodeErr = lactssl.json.decode(response.body)
    if decodeErr then return nil, "digitalocean records response is invalid: " .. tostring(decodeErr) end
    if type(data) ~= "table" or type(data.domain_records) ~= "table" then break end

    for _, record in ipairs(data.domain_records) do
      local name = strip_dot(record.name or "")
      local value = tostring(record.data or "")
      if record.type == "TXT" and name == fqdn
        and (value == challenge.value or value == '"' .. challenge.value .. '"') then
        local deleteResponse, deleteErr = lactssl.http.request({
          method = "DELETE",
          url = records_url(zone) .. "/" .. tostring(record.id),
          headers = headers(token),
          timeout_ms = 30000,
        })
        if deleteErr then return nil, deleteErr end
        if not deleteResponse.ok then return fail("digitalocean delete record failed", deleteResponse) end
        return true
      end
    end

    if #data.domain_records < 200 then break end
    page = page + 1
  end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return update(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return update(ctx, true) end

return plugin
