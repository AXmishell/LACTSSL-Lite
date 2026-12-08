-- lactssl-plugin-files: {"i18n.json":"b6247bce1634ad8efcf311899e6a5db53f3d6920630fefd5682cb4950c19a476","plugin.json":"eb2ccff0b0fa7caecdbff70dbfa1fad77107dc0aa18972a05b44373da32e7881"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "azion",
  name = "Azion",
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
            key = "azion_page_size",
            label = "Page Size",
            type = "text",
          },
          {
            key = "azion_personal_token",
            label = "Personal Token",
            secret = true,
            type = "password",
          },
        },
        id = "azion",
        name = "Azion",
      },
    },
  },
}

local BASE = "https://api.azionapi.net"
local TTL = 120

local function strip_dot(value)
  value = lactssl.util.trim(value or "")
  if value == "" then return "" end
  return (string.gsub(value, "%.$", ""))
end

local function suffixes(fqdn)
  local labels = {}
  for label in string.gmatch(strip_dot(fqdn), "[^.]+") do labels[#labels + 1] = label end
  local out = {}
  for index = 1, #labels do
    local name = table.concat(labels, ".", index, #labels)
    local first = string.match(name, "^[^.]+") or ""
    if string.sub(first, 1, 1) ~= "_" then out[#out + 1] = name end
  end
  return out
end

local function ends_with(host, zone)
  host, zone = string.lower(host), string.lower(zone)
  if host == zone then return true end
  if #zone >= #host then return false end
  return string.sub(host, -#zone) == zone and string.sub(host, #host - #zone, #host - #zone) == "."
end

local function relative(fqdn, zone)
  local host, base = strip_dot(fqdn), strip_dot(zone)
  if string.lower(host) == string.lower(base) then return "" end
  if ends_with(host, base) then return string.sub(host, 1, #host - #base - 1) end
  return host
end

local function decode(response)
  local body = lactssl.util.trim((response and response.body) or "")
  if body == "" then return nil end
  return lactssl.json.decode(body)
end

local function describe(response)
  local body = lactssl.util.truncate_utf8(((response and response.body) or ""), 400)
  return "HTTP " .. tostring((response and response.status) or 0) .. " " .. tostring(body)
end

local function segment(value)
  return lactssl.encoding.url_path_escape(tostring(value))
end

local function client_of(cfg)
  local token = lactssl.cfg.string(cfg, "azion_personal_token", "")
  if token == "" then return nil, "azion personal token is required" end
  local page_size = lactssl.cfg.int(cfg, "azion_page_size", 50)
  if page_size <= 0 then page_size = 50 end
  return {
    headers = {
      ["Authorization"] = "Token " .. token,
      ["Accept"] = "application/json; version=3",
    },
    page_size = page_size,
  }
end

local function list_zones(client)
  local zones = {}
  for page = 1, 50 do
    local response, err = lactssl.http.request({
      method = "GET",
      url = BASE .. "/intelligent_dns",
      query = { page = tostring(page), page_size = tostring(client.page_size) },
      headers = client.headers,
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if not response.ok then return nil, "azion list zones failed: " .. describe(response) end
    local data = decode(response) or {}
    local results = data.results or {}
    for _, zone in ipairs(results) do zones[#zones + 1] = zone end
    local total = tonumber(data.total_pages) or page
    if page >= total then break end
  end
  return zones
end

local function find_zone(client, fqdn)
  local zones, err = list_zones(client)
  if not zones then return nil, err end
  for _, candidate in ipairs(suffixes(fqdn)) do
    for _, zone in ipairs(zones) do
      local domain = strip_dot(zone.domain or zone.name or "")
      if domain ~= "" and string.lower(domain) == string.lower(candidate) then
        return zone
      end
    end
  end
  return nil, "azion zone not found for " .. strip_dot(fqdn)
end

local function find_record(client, zone_id, entry)
  for page = 1, 50 do
    local response, err = lactssl.http.request({
      method = "GET",
      url = BASE .. "/intelligent_dns/" .. segment(zone_id) .. "/records",
      query = { page = tostring(page), page_size = tostring(client.page_size) },
      headers = client.headers,
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if not response.ok then return nil, "azion list records failed: " .. describe(response) end
    local data = decode(response) or {}
    local results = data.results or {}
    for _, record in ipairs(results.records or {}) do
      if string.upper(tostring(record.record_type or "")) == "TXT"
        and string.lower(strip_dot(record.entry or "")) == string.lower(entry) then
        return record
      end
    end
    local total = tonumber(data.total_pages) or page
    if page >= total then break end
  end
  return nil
end

local function put_record(client, zone_id, record_id, entry, answers, ttl, description)
  local payload = {
    entry = entry,
    record_type = "TXT",
    answers_list = lactssl.json.array(answers),
    ttl = ttl,
  }
  if description and description ~= "" then payload.description = description end
  local response, err = lactssl.http.request({
    method = "PUT",
    url = BASE .. "/intelligent_dns/" .. segment(zone_id) .. "/records/" .. segment(record_id),
    headers = client.headers,
    json = payload,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "azion update record failed: " .. describe(response) end
  return true
end

local function resolve(ctx)
  local client, err = client_of(ctx.config or {})
  if not client then return nil, err end
  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(client, challenge.fqdn)
  if not zone then return nil, zoneErr end
  local entry = relative(challenge.fqdn, zone.domain or zone.name or "")
  if entry == "" then entry = "@" end
  return { client = client, challenge = challenge, zone = zone, entry = entry }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local client, challenge, zone, entry = state.client, state.challenge, state.zone, state.entry
  local existing, err = find_record(client, zone.id, entry)
  if err then return nil, err end
  if existing then
    local answers = {}
    for _, answer in ipairs(existing.answers_list or {}) do answers[#answers + 1] = answer end
    answers[#answers + 1] = challenge.value
    return put_record(client, zone.id, existing.record_id, entry, answers, tonumber(existing.ttl) or TTL, existing.description)
  end
  local response, httpErr = lactssl.http.request({
    method = "POST",
    url = BASE .. "/intelligent_dns/" .. segment(zone.id) .. "/records",
    headers = client.headers,
    json = {
      entry = entry,
      record_type = "TXT",
      answers_list = lactssl.json.array({ challenge.value }),
      ttl = TTL,
    },
    timeout_ms = 30000,
  })
  if httpErr then return nil, httpErr end
  if not response.ok then return nil, "azion create record failed: " .. describe(response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local client, challenge, zone, entry = state.client, state.challenge, state.zone, state.entry
  local existing, err = find_record(client, zone.id, entry)
  if err then return nil, err end
  if not existing then return true end
  local remaining = {}
  for _, answer in ipairs(existing.answers_list or {}) do
    if answer ~= challenge.value then remaining[#remaining + 1] = answer end
  end
  if #remaining == 0 then
    local response, httpErr = lactssl.http.request({
      method = "DELETE",
      url = BASE .. "/intelligent_dns/" .. segment(zone.id) .. "/records/" .. segment(existing.record_id),
      headers = client.headers,
      timeout_ms = 30000,
    })
    if httpErr then return nil, httpErr end
    if not response.ok and response.status ~= 404 then
      return nil, "azion delete record failed: " .. describe(response)
    end
    return true
  end
  return put_record(client, zone.id, existing.record_id, entry, remaining, tonumber(existing.ttl) or TTL, existing.description)
end

return plugin
