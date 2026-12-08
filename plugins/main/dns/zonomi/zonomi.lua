-- lactssl-plugin-files: {"i18n.json":"1ce7a8172f708a7f3f5e8b47b0bdc310c92f10b1e918fcbc4f4427c121d236c9","plugin.json":"f3ba3777e33a9eb7da7d4e6be078a686f9b69b697dbe1887dc7366167e2173d1"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "zonomi",
  name = "Zonomi DNS",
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
            key = "zonomi_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "zonomi",
        name = "Zonomi DNS",
      },
    },
  },
}

local default_endpoint = "https://zonomi.com/app/dns/dyndns.jsp"
local default_ttl = 3600

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function unfqdn(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function lower(value)
  return string.lower(unfqdn(value))
end

local function xml_unescape(value)
  local text = tostring(value or "")
  text = string.gsub(text, "&lt;", "<")
  text = string.gsub(text, "&gt;", ">")
  text = string.gsub(text, "&quot;", '"')
  text = string.gsub(text, "&apos;", "'")
  text = string.gsub(text, "&amp;", "&")
  return text
end

local function attributes(text)
  local out = {}
  for key, value in string.gmatch(text, "([%w_%-]+)%s*=%s*\"([^\"]*)\"") do
    out[string.lower(key)] = xml_unescape(value)
  end
  for key, value in string.gmatch(text, "([%w_%-]+)%s*=%s*'([^']*)'") do
    out[string.lower(key)] = xml_unescape(value)
  end
  return out
end

local function records_of(body)
  local records = {}
  for raw in string.gmatch(tostring(body or ""), "<record%s+([^>]-)/?>") do
    records[#records + 1] = attributes(raw)
  end
  return records
end

local function xml_error(body)
  local text = string.match(tostring(body or ""), "<error>(.-)</error>")
  if text and trim(text) ~= "" then return xml_unescape(trim(text)) end
  return nil
end

local function describe(response)
  local apiError = xml_error(response and response.body or "")
  if apiError then return apiError end
  local body = trim(response and response.body or "")
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(body, 300)
end

local function same_value(actual, expected)
  actual = tostring(actual or "")
  return actual == expected or actual == '"' .. expected .. '"'
end

local function api_key(ctx)
  local key = trim(lactssl.cfg.string(ctx.config or {}, "zonomi_api_key", ""))
  if key == "" then return nil, "zonomi api key is required" end
  return key
end

local function endpoint(ctx)
  local value = trim(lactssl.cfg.string(ctx.config or {}, "zonomi_endpoint", default_endpoint))
  if value == "" then value = default_endpoint end
  return value
end

local function ttl(ctx)
  local value = lactssl.cfg.int(ctx.config or {}, "zonomi_ttl", default_ttl)
  if value <= 0 then value = default_ttl end
  return value
end

local function encode_query(params)
  local parts = {}
  for key, value in pairs(params) do
    parts[#parts + 1] = key .. "=" .. lactssl.encoding.rfc3986_encode(tostring(value or ""), true)
  end
  table.sort(parts)
  return table.concat(parts, "&")
end

local function call(ctx, params)
  local key, keyErr = api_key(ctx)
  if not key then return nil, keyErr end
  params.api_key = key
  local response, err = lactssl.http.request({
    method = "GET",
    url = endpoint(ctx) .. "?" .. encode_query(params),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "zonomi request failed: " .. describe(response)
  end
  return response
end

local function add_params(actions)
  local params = {}
  if #actions == 1 then
    local action = actions[1]
    params.action = "SET"
    params.name = action.name
    params.type = "TXT"
    params.value = action.value
    params.ttl = tostring(action.ttl)
    return params
  end
  for index, action in ipairs(actions) do
    local key = "[" .. tostring(index - 1) .. "]"
    params["action" .. key] = "SET"
    params["name" .. key] = action.name
    params["type" .. key] = "TXT"
    params["value" .. key] = action.value
    params["ttl" .. key] = tostring(action.ttl)
  end
  return params
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local name = lower(challenge.fqdn)
  local value_ttl = ttl(ctx)

  local response, err = call(ctx, {
    action = "QUERY",
    name = name,
    type = "TXT",
  })
  if err then return nil, err end

  local actions = {}
  for _, record in ipairs(records_of(response.body)) do
    if same_value(record.content, challenge.value) then return true end
    if trim(record.content) ~= "" then
      actions[#actions + 1] = {
        name = trim(record.name) ~= "" and unfqdn(record.name) or name,
        value = record.content,
        ttl = value_ttl,
      }
    end
  end
  actions[#actions + 1] = { name = name, value = challenge.value, ttl = value_ttl }

  local result, setErr = call(ctx, add_params(actions))
  if setErr then return nil, setErr end
  if not result.ok then
    return nil, "zonomi add txt record failed: " .. describe(result)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local name = lower(challenge.fqdn)

  local response, err = call(ctx, {
    action = "DELETE",
    name = name,
    type = "TXT",
    value = challenge.value,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "zonomi remove txt record failed: " .. describe(response)
  end
  return true
end

return plugin
