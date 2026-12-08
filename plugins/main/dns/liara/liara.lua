-- lactssl-plugin-files: {"i18n.json":"93b0751948651f5a3e414399644bc7fb9b79c722f4a708c5f7bbeb548093338f","plugin.json":"1cdbe8dda9ee302b4162eca645d34446b6a73267ee6eab2878a0cb420bd82872"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "liara",
  name = "Liara",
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
            key = "liara_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            type = "password",
          },
          {
            key = "liara_team_id",
            label = "Team ID",
            type = "text",
          },
        },
        id = "liara",
        name = "Liara",
      },
    },
  },
}

local base_url = "https://dns-service.iran.liara.ir"
local TTL = 3600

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
  for i = 1, #labels do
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
  if type(answers) ~= "table" then answers = data.Authority end
  if type(answers) ~= "table" then return nil end
  for _, answer in ipairs(answers) do
    if tonumber(answer.type) == 6 and answer.name then
      return lower(trim_dot(answer.name))
    end
  end
  return nil
end

local function find_zone(fqdn)
  for _, name in ipairs(candidates(fqdn)) do
    local zone = lookup_soa(name)
    if zone then return zone end
  end
  return nil, "liara could not find zone for " .. trim_dot(fqdn)
end

local function config(ctx)
  local cfg = ctx.config or {}
  local apiKey = lactssl.cfg.string(cfg, "liara_api_key", "")
  if apiKey == "" then return nil, "liara API key is required" end
  return {
    apiKey = apiKey,
    teamID = lactssl.util.trim(lactssl.cfg.string(cfg, "liara_team_id", "")),
  }
end

local function describe(response)
  return "HTTP " .. tostring((response and response.status) or 0) .. " "
    .. lactssl.util.truncate_utf8(((response and response.body) or ""), 400)
end

local function headers(conf, json)
  local value = {
    ["Authorization"] = "Bearer " .. conf.apiKey,
    ["Accept"] = "application/json",
  }
  if json then value["Content-Type"] = "application/json" end
  return value
end

local function query_of(conf)
  if conf.teamID == "" then return nil end
  return { teamID = conf.teamID }
end

local function zone_path(zone)
  return "/api/v1/zones/" .. lactssl.encoding.url_path_escape(zone) .. "/dns-records"
end

local function decode_data(response)
  if lactssl.util.trim(response.body or "") == "" then return nil end
  local decoded = lactssl.json.decode(response.body)
  if type(decoded) ~= "table" then return nil end
  return decoded.data
end

local function change(ctx, clear)
  local conf, cfgErr = config(ctx)
  if not conf then return nil, cfgErr end
  local challenge = lactssl.record.get(ctx)
  local fqdn = trim_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(fqdn)
  if not zone then return nil, zoneErr end
  if lower(fqdn) == zone then
    return nil, "liara challenge FQDN must be inside a zone"
  end
  local subDomain = string.sub(fqdn, 1, #fqdn - #zone - 1)

  if clear then
    local response, err = lactssl.http.request({
      method = "GET",
      url = base_url .. zone_path(zone),
      query = query_of(conf),
      headers = headers(conf, false),
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if not response.ok then return nil, "liara list records failed: " .. describe(response) end
    local records = decode_data(response)
    if type(records) ~= "table" then records = {} end
    local deleted = 0
    for _, record in ipairs(records) do
      local matches = false
      if type(record) == "table" and record.id and record.type == "TXT"
        and lower(record.name or "") == lower(subDomain) then
        for _, content in ipairs(record.contents or {}) do
          if type(content) == "table" and content.text == challenge.value then matches = true end
        end
      end
      if matches then
        local removed, deleteErr = lactssl.http.request({
          method = "DELETE",
          url = base_url .. zone_path(zone) .. "/" .. lactssl.encoding.url_path_escape(record.id),
          query = query_of(conf),
          headers = headers(conf, false),
          timeout_ms = 30000,
        })
        if deleteErr then return nil, deleteErr end
        if not removed.ok and removed.status ~= 404 then
          return nil, "liara delete record failed: " .. describe(removed)
        end
        deleted = deleted + 1
      end
    end
    if deleted == 0 then
      lactssl.log.debug("liara: no TXT record matched " .. fqdn)
    end
    return true
  end

  local response, err = lactssl.http.request({
    method = "POST",
    url = base_url .. zone_path(zone),
    query = query_of(conf),
    headers = headers(conf, true),
    json = {
      type = "TXT",
      name = subDomain,
      contents = { { text = challenge.value } },
      ttl = TTL,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "liara create record failed: " .. describe(response) end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, true) end

return plugin
