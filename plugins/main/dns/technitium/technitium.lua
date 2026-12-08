-- lactssl-plugin-files: {"i18n.json":"a671d569a635b5eb1005ecd7d07baa19707e16f17374f7c9ad4bc1570430de1c","plugin.json":"b246e679fa2ba8baa70ac8ffd881ee7bae08b5e5af8f627408eb0d54b7f0cba9"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "technitium",
  name = "Technitium",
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
            key = "technitium_server_base_url",
            label = "Server Base URL",
            required = true,
            type = "text",
          },
          {
            key = "technitium_api_token",
            label = "",
            label_key = "meta.field.api_token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "technitium",
        name = "Technitium",
      },
    },
  },
}

local function trim(value) return lactssl.util.trim(tostring(value or "")) end

local function describe(response)
  return "HTTP " .. tostring((response and response.status) or 0) .. " "
    .. lactssl.util.truncate_utf8(trim((response and response.body) or ""), 300)
end

local function base_url(cfg)
  local base = trim(lactssl.cfg.string(cfg, "technitium_server_base_url", ""))
  if base == "" then return nil, "technitium server base url is required" end
  return (string.gsub(base, "/+$", ""))
end

local function api_error(data)
  local message = data.errorMessage
  if type(message) ~= "string" or message == "" then message = data.innerErrorMessage end
  if type(message) ~= "string" or message == "" then message = "unknown error" end
  return "technitium API error: " .. message
end

local function call(base, token, path, values)
  local payload = { token = token }
  if type(values) == "table" then
    for key, value in pairs(values) do payload[key] = value end
  end
  local response, err = lactssl.http.request({
    method = "POST",
    url = base .. path,
    form = payload,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local data = lactssl.json.decode(trim(response.body))
  if not response.ok then
    if type(data) == "table" and type(data.status) == "string" and data.status ~= "ok" then
      return nil, api_error(data)
    end
    return nil, "technitium request failed: " .. describe(response)
  end
  if type(data) ~= "table" then return nil, "technitium response is invalid" end
  if data.status ~= "ok" then return nil, api_error(data) end
  return data
end

local function rdata_value(record)
  local rdata = record.rData or record.rdata
  if type(rdata) ~= "table" then return nil end
  for _, key in ipairs({ "text", "textValue", "value" }) do
    if type(rdata[key]) == "string" then return rdata[key] end
  end
  for _, value in pairs(rdata) do
    if type(value) == "string" then return value end
  end
  return nil
end

local function list_txt_values(base, token, fqdn)
  local data, err = call(base, token, "/api/zones/records/get", {
    domain = fqdn,
    listZone = "false",
  })
  if not data then return nil, err end
  local response = data.response
  local records = type(response) == "table" and response.records or nil
  local values = {}
  if type(records) == "table" then
    for _, record in ipairs(records) do
      if type(record) == "table" and trim(record.type) == "TXT" then
        local value = rdata_value(record)
        if value then values[#values + 1] = value end
      end
    end
  end
  return values
end

local function context_of(ctx)
  local cfg = ctx.config or {}
  local token = lactssl.cfg.string(cfg, "technitium_api_token", "")
  if token == "" then return nil, "technitium api token is required" end
  local base, baseErr = base_url(cfg)
  if not base then return nil, baseErr end
  local challenge = lactssl.record.get(ctx)
  return { base = base, token = token, challenge = challenge }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, contextErr = context_of(ctx)
  if not state then return nil, contextErr end

  local values, listErr = list_txt_values(state.base, state.token, state.challenge.fqdn)
  if not values then return nil, listErr end
  for _, value in ipairs(values) do
    if value == state.challenge.value then
      lactssl.log.debug("technitium: TXT record already present for " .. state.challenge.fqdn)
      return true
    end
  end

  local _, err = call(state.base, state.token, "/api/zones/records/add", {
    domain = state.challenge.fqdn,
    type = "TXT",
    text = state.challenge.value,
  })
  if err then return nil, err end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, contextErr = context_of(ctx)
  if not state then return nil, contextErr end

  local values, listErr = list_txt_values(state.base, state.token, state.challenge.fqdn)
  if not values then
    lactssl.log.debug("technitium: skip cleanup, cannot list records: " .. tostring(listErr))
    return true
  end

  local found = false
  for _, value in ipairs(values) do
    if value == state.challenge.value then
      found = true
      break
    end
  end
  if not found then return true end

  local _, err = call(state.base, state.token, "/api/zones/records/delete", {
    domain = state.challenge.fqdn,
    type = "TXT",
    text = state.challenge.value,
  })
  if err then
    local message = string.lower(tostring(err))
    if lactssl.util.contains(message, "not found") or lactssl.util.contains(message, "cannot find") then
      return true
    end
    return nil, err
  end
  return true
end

return plugin
