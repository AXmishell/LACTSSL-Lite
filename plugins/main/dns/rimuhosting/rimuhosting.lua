-- lactssl-plugin-files: {"i18n.json":"09bb97cf3f3219e32bf9e1c79ad3324d1200115bc906cdc29fd961a4c02402bf","plugin.json":"10a7e0eb9a56d7428964560598e543c80dadc83e7cd496a93686a27f170dbe80"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "rimuhosting",
  name = "RimuHosting DNS",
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
            key = "rimuhosting_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "rimuhosting",
        name = "RimuHosting DNS",
      },
    },
  },
}

local base_url = "https://rimuhosting.com/dns/dyndns.jsp"
local ttl = 3600

local function unfqdn(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(text, 300)
end

local function xml_unescape(value)
  value = string.gsub(value or "", "&#x(%x+);", function(code)
    local number = tonumber(code, 16)
    if number then return string.char(number) end
    return ""
  end)
  value = string.gsub(value or "", "&#(%d+);", function(code)
    local number = tonumber(code)
    if number then return string.char(number) end
    return ""
  end)
  value = string.gsub(value, "&quot;", '"')
  value = string.gsub(value, "&apos;", "'")
  value = string.gsub(value, "&lt;", "<")
  value = string.gsub(value, "&gt;", ">")
  value = string.gsub(value, "&amp;", "&")
  return value
end

local function attributes_of(text)
  local attributes = {}
  for key, value in string.gmatch(text or "", '([%w_:%-]+)%s*=%s*"([^"]*)"') do
    attributes[key] = xml_unescape(value)
  end
  for key, value in string.gmatch(text or "", "([%w_:%-]+)%s*=%s*'([^']*)'") do
    attributes[key] = xml_unescape(value)
  end
  return attributes
end

local function parse_records(body)
  local records = {}
  for raw in string.gmatch(body or "", "<record%s+([^>]-)/?>") do
    local attributes = attributes_of(raw)
    records[#records + 1] = {
      name = attributes.name or "",
      type = attributes.type or "",
      content = attributes.content or "",
      ttl = tonumber(attributes.ttl or "") or ttl,
    }
  end
  return records
end

local function is_ok(body)
  local value = string.match(body or "", 'is_ok%s*=%s*"([^"]*)"')
  if value == nil then return true end
  return lower(value) == "true"
end

local function error_text(body)
  local text = string.match(body or "", "<error[^>]*>(.-)</error>")
  if text then return lactssl.util.trim(text) end
  local message = string.match(body or "", 'is_ok%s*=%s*"false"')
  if message then return "is_ok=false" end
  return nil
end

local function api_key(ctx)
  return lactssl.cfg.string(ctx.config or {}, "rimuhosting_api_key", "")
end

local function request(ctx, query)
  local key = api_key(ctx)
  if key == "" then return nil, "rimuhosting api_key is required" end

  local params = {}
  for name, value in pairs(query) do params[name] = tostring(value) end
  params.api_key = key

  local response, err = lactssl.http.request({
    method = "GET",
    url = base_url,
    query = params,
    headers = { ["Accept"] = "text/xml, application/xml" },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  return response
end

local function query_txt(ctx, name)
  local response, err = request(ctx, {
    action = "QUERY",
    name = name,
    type = "TXT",
  })
  if not response then return nil, err end
  if not response.ok then
    return nil, "rimuhosting query records failed: " .. describe(response)
  end
  if not is_ok(response.body) then
    return nil, "rimuhosting query records failed: " .. tostring(error_text(response.body) or describe(response))
  end
  return parse_records(response.body)
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if api_key(ctx) == "" then return nil, "rimuhosting api_key is required" end

  local challenge = lactssl.record.get(ctx)
  local name = unfqdn(challenge.fqdn)

  local existing, queryErr = query_txt(ctx, name)
  if not existing then return nil, queryErr end

  -- SET 会覆盖同名 TXT 记录，因此先把既有记录重新写回。
  local actions = {
    { action = "SET", name = name, type = "TXT", value = challenge.value, ttl = ttl },
  }
  for _, record in ipairs(existing) do
    actions[#actions + 1] = {
      action = "SET",
      name = record.name ~= "" and record.name or name,
      type = "TXT",
      value = record.content,
      ttl = record.ttl,
    }
  end

  local query = {}
  if #actions == 1 then
    query.action = actions[1].action
    query.name = actions[1].name
    query.type = actions[1].type
    query.value = actions[1].value
    query.ttl = actions[1].ttl
  else
    for index, action in ipairs(actions) do
      local position = index - 1
      query["action[" .. position .. "]"] = action.action
      query["name[" .. position .. "]"] = action.name
      query["type[" .. position .. "]"] = action.type
      query["value[" .. position .. "]"] = action.value
      query["ttl[" .. position .. "]"] = action.ttl
    end
  end

  local response, err = request(ctx, query)
  if not response then return nil, err end
  if not response.ok then
    return nil, "rimuhosting add record failed: " .. describe(response)
  end
  if not is_ok(response.body) then
    return nil, "rimuhosting add record failed: " .. tostring(error_text(response.body) or describe(response))
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if api_key(ctx) == "" then return nil, "rimuhosting api_key is required" end

  local challenge = lactssl.record.get(ctx)

  local response, err = request(ctx, {
    action = "DELETE",
    name = unfqdn(challenge.fqdn),
    type = "TXT",
    value = challenge.value,
  })
  if not response then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "rimuhosting delete record failed: " .. describe(response)
  end

  if not is_ok(response.body) then
    local text = lower(tostring(error_text(response.body) or "")) .. " " .. lower(response.body or "")
    if lactssl.util.contains(text, "not found")
      or lactssl.util.contains(text, "no such")
      or lactssl.util.contains(text, "does not exist")
      or lactssl.util.contains(text, "unknown") then
      return true
    end
    return nil, "rimuhosting delete record failed: " .. tostring(error_text(response.body) or describe(response))
  end
  return true
end

return plugin
