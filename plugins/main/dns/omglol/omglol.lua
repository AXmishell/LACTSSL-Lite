-- lactssl-plugin-files: {"i18n.json":"912647611b3d24339a2079c3854d7ec658e98ee3c848c0d557ac157a9589438f","plugin.json":"19e95017c35f227acac60e1da3be1c722907b0bae1253810af5695209e4039fd"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "omglol",
  name = "omg.lol",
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
            key = "omglol_api_key",
            label = "API key",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "omglol",
        name = "omg.lol",
      },
    },
  },
}

local base_url = "https://api.omg.lol"
local ttl = 120
local root_zone = "omg.lol"

local function unfqdn(name)
  return (string.gsub(lactssl.util.trim(name or ""), "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring((response and response.status) or 0) end
  return lactssl.util.truncate_utf8(text, 300)
end

local function api_key_of(ctx)
  local key = lactssl.cfg.string(ctx.config or {}, "omglol_api_key", "")
  if key == "" then return nil, "omg.lol API key is required" end
  return key
end

local function call(ctx, method, path, payload)
  local key, keyErr = api_key_of(ctx)
  if not key then return nil, keyErr end
  local options = {
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. key,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then
    options.headers["Content-Type"] = "application/json"
    options.json = payload
  end
  return lactssl.http.request(options)
end

local function decode(response)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return nil end
  local data = lactssl.json.decode(response.body)
  if type(data) ~= "table" then return nil end
  return data
end

local function error_message(data)
  if type(data) == "table" then
    local outer = data.response
    if type(outer) == "table" and outer.message ~= nil and tostring(outer.message) ~= "" then
      return tostring(outer.message)
    end
    if data.message ~= nil and tostring(data.message) ~= "" then return tostring(data.message) end
  end
  return nil
end

local function split_address(fqdn)
  local name = lower(unfqdn(fqdn))
  if name == root_zone then
    return nil, "omg.lol requires an address subdomain: " .. name
  end
  local suffix = "." .. root_zone
  if string.sub(name, -#suffix) ~= suffix then
    return nil, name .. " is not under " .. root_zone
  end
  local sub = string.sub(name, 1, #name - #suffix)
  local labels = {}
  for label in string.gmatch(sub, "[^.]+") do labels[#labels + 1] = label end
  if #labels == 0 then
    return nil, "omg.lol address is empty for " .. name
  end
  local address = labels[#labels]
  local record_name = table.concat(labels, ".", 1, #labels - 1)
  return address, record_name
end

local function resolve(ctx)
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local address, name = split_address(fqdn)
  if not address then return nil, name end
  return { challenge = challenge, fqdn = fqdn, address = address, name = name }
end

local function address_path(address)
  return "/address/" .. lactssl.encoding.url_path_escape(address) .. "/dns"
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local response, err = call(ctx, "POST", address_path(state.address), {
    name = state.name,
    content = state.challenge.value,
    ttl = ttl,
    type = "TXT",
  })
  if err then return nil, err end
  local data = decode(response)
  if not response.ok then
    return nil, "omg.lol create record failed: " .. (error_message(data) or describe(response))
  end
  if type(data) ~= "table" or type(data.response) ~= "table" then
    return nil, "omg.lol create record returned an unexpected response"
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local response, err = call(ctx, "GET", address_path(state.address))
  if err then return nil, err end
  local data = decode(response)
  if not response.ok then
    return nil, "omg.lol list records failed: " .. (error_message(data) or describe(response))
  end
  local records = type(data) == "table" and type(data.response) == "table" and data.response.dns or nil
  if type(records) ~= "table" then return true end
  for _, record in ipairs(records) do
    if type(record) == "table" and record.id ~= nil
      and string.upper(tostring(record.type or "")) == "TXT"
      and lower(tostring(record.name or "")) == lower(state.name)
      and tostring(record.content or "") == state.challenge.value then
      local deleteResponse, deleteErr = call(ctx, "DELETE",
        address_path(state.address) .. "/" .. lactssl.encoding.url_path_escape(tostring(record.id)))
      if deleteErr then return nil, deleteErr end
      if not deleteResponse.ok and deleteResponse.status ~= 404 then
        local details = decode(deleteResponse)
        return nil, "omg.lol delete record failed: " .. (error_message(details) or describe(deleteResponse))
      end
    end
  end
  return true
end

return plugin
