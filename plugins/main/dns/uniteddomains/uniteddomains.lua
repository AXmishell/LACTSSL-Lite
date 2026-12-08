-- lactssl-plugin-files: {"i18n.json":"9165ae30296d97aa3b80caa7d290a016a9f85f2fdb93e9e56a176c9093f93e9c","plugin.json":"6904eb84c5d53ae83c61c9c6273303ef4e6efc00ee8eccd20a5391b2468922a8"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "uniteddomains",
  name = "United-Domains",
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
            key = "uniteddomains_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "uniteddomains",
        name = "United-Domains",
      },
    },
  },
}

local BASE_URL = "https://dnsapi.united-domains.de/dns"
local TTL = 300

local function trim(value) return lactssl.util.trim(tostring(value or "")) end

local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end

local function segment(value) return lactssl.encoding.url_path_escape(tostring(value)) end

local function describe(response)
  return "HTTP " .. tostring((response and response.status) or 0) .. " "
    .. lactssl.util.truncate_utf8(trim((response and response.body) or ""), 300)
end

local function headers(apiKey)
  return {
    ["X-Api-Key"] = apiKey,
    ["Accept"] = "application/json",
    ["Content-Type"] = "application/json",
  }
end

local function unquote(value)
  local text = trim(value)
  text = string.gsub(text, '^"', "")
  text = string.gsub(text, '"$', "")
  return text
end

local function pick_zone(zones, name)
  local best
  for _, zone in ipairs(zones) do
    if type(zone) == "table" and type(zone.name) == "string" then
      local zoneName = strip_dot(zone.name)
      if (zoneName == name or lactssl.util.has_suffix(name, "." .. zoneName))
        and (best == nil or #zoneName > #best.name) then
        best = { id = zone.id, name = zoneName }
      end
    end
  end
  return best
end

local function list_zones(apiKey)
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE_URL .. "/v1/zones",
    headers = headers(apiKey),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "uniteddomains list zones failed: " .. describe(response) end
  local zones = lactssl.json.decode(trim(response.body))
  if type(zones) ~= "table" then return nil, "uniteddomains zones response is invalid" end
  return zones
end

local function list_records(apiKey, zone, name)
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE_URL .. "/v1/zones/" .. segment(zone.id),
    query = { suffix = name, recordType = "TXT" },
    headers = headers(apiKey),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if response.status == 404 then return {} end
  if not response.ok then return nil, "uniteddomains list records failed: " .. describe(response) end
  local data = lactssl.json.decode(trim(response.body))
  if type(data) ~= "table" then return nil, "uniteddomains records response is invalid" end
  return data.records or {}
end

local function context_of(ctx)
  local apiKey = lactssl.cfg.string(ctx.config or {}, "uniteddomains_api_key", "")
  if apiKey == "" then return nil, "uniteddomains api key is required" end
  local challenge = lactssl.record.get(ctx)
  local zones, zonesErr = list_zones(apiKey)
  if not zones then return nil, zonesErr end
  local zone = pick_zone(zones, strip_dot(challenge.fqdn))
  if not zone then return nil, "uniteddomains could not find a zone for " .. challenge.fqdn end
  return { apiKey = apiKey, challenge = challenge, zone = zone, name = strip_dot(challenge.fqdn) }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, contextErr = context_of(ctx)
  if not state then return nil, contextErr end

  local records, listErr = list_records(state.apiKey, state.zone, state.name)
  if not records then return nil, listErr end

  local payload = {}
  for _, record in ipairs(records) do
    payload[#payload + 1] = record
    if trim(record.type) == "TXT" and strip_dot(record.name) == state.name
      and unquote(record.content) == state.challenge.value then
      lactssl.log.debug("uniteddomains: TXT record already present for " .. state.name)
      return true
    end
  end

  payload[#payload + 1] = {
    name = state.name,
    content = state.challenge.value,
    ttl = TTL,
    type = "TXT",
  }

  local response, err = lactssl.http.request({
    method = "PATCH",
    url = BASE_URL .. "/v1/zones/" .. segment(state.zone.id),
    headers = headers(state.apiKey),
    json = payload,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "uniteddomains update records failed: " .. describe(response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, contextErr = context_of(ctx)
  if not state then return nil, contextErr end

  local records, listErr = list_records(state.apiKey, state.zone, state.name)
  if not records then
    lactssl.log.debug("uniteddomains: skip cleanup, cannot list records: " .. tostring(listErr))
    return true
  end

  local deleted = 0
  for _, record in ipairs(records) do
    if trim(record.type) == "TXT" and strip_dot(record.name) == state.name
      and unquote(record.content) == state.challenge.value and record.id then
      local response, err = lactssl.http.request({
        method = "DELETE",
        url = BASE_URL .. "/v1/zones/" .. segment(state.zone.id) .. "/records/" .. segment(record.id),
        headers = headers(state.apiKey),
        timeout_ms = 30000,
      })
      if err then return nil, err end
      if not response.ok and response.status ~= 404 then
        return nil, "uniteddomains delete record failed: " .. describe(response)
      end
      deleted = deleted + 1
    end
  end
  if deleted == 0 then
    lactssl.log.debug("uniteddomains: no matching TXT record for " .. state.name)
  end
  return true
end

return plugin
