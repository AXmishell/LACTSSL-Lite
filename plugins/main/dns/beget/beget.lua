-- lactssl-plugin-files: {"i18n.json":"0a92c34347eaae083091033fbaff00d8adde6bdef7905f964b369bb106989812","plugin.json":"82282a4bf41ebb2a956333c1f827238917389ff91d0f32e2b39a2b4cc7972f6a"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "beget",
  name = "Beget.com",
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
            key = "beget_username",
            label = "",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "beget_password",
            label = "",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "beget",
        name = "Beget.com",
      },
    },
  },
}

local BASE = "https://api.beget.com/api/"
local TTL = 300

local function strip_dot(value)
  value = lactssl.util.trim(value or "")
  if value == "" then return "" end
  return (string.gsub(value, "%.$", ""))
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

local function call(cfg, method, payload)
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE .. "dns/" .. method,
    query = {
      input_data = lactssl.json.encode(payload),
      login = lactssl.cfg.string(cfg, "beget_username", ""),
      passwd = lactssl.cfg.string(cfg, "beget_password", ""),
      input_format = "json",
      output_format = "json",
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "beget " .. method .. " failed: " .. describe(response) end
  local data = decode(response)
  if type(data) ~= "table" then return nil, "beget " .. method .. " returned an invalid response" end
  if data.status ~= "success" then
    return nil, "beget " .. method .. " failed: " .. tostring(data.error_text or data.status)
  end
  local answer = data.answer
  if type(answer) ~= "table" then return nil, "beget " .. method .. " returned no answer" end
  if answer.status ~= "success" then
    return nil, "beget " .. method .. " failed: " .. tostring(answer.error_text or answer.status)
  end
  local result = answer.result
  if type(result) == "string" then result = lactssl.json.decode(result) end
  return result
end

local function txt_records(cfg, fqdn)
  local result, err = call(cfg, "getData", { fqdn = strip_dot(fqdn) })
  if not result then return nil, err end
  local records = result.records or {}
  return records.TXT or {}
end

local function normalize(record)
  local value = record.txtdata
  if value == nil or value == "" then value = record.value end
  return {
    value = value or "",
    priority = tonumber(record.priority) or 0,
    ttl = tonumber(record.ttl) or TTL,
  }
end

local function change(cfg, fqdn, records)
  local payload = {
    fqdn = strip_dot(fqdn),
    records = { TXT = lactssl.json.array(records) },
  }
  return call(cfg, "changeRecords", payload)
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cfg = ctx.config or {}
  if lactssl.cfg.string(cfg, "beget_username", "") == "" or lactssl.cfg.string(cfg, "beget_password", "") == "" then
    return nil, "beget username and password are required"
  end
  local challenge = lactssl.record.get(ctx)
  local records, err = txt_records(cfg, challenge.fqdn)
  if not records then return nil, err end
  local updated = {}
  for _, record in ipairs(records) do updated[#updated + 1] = normalize(record) end
  updated[#updated + 1] = { value = challenge.value, priority = 10, ttl = TTL }
  local _, changeErr = change(cfg, challenge.fqdn, updated)
  if changeErr then return nil, changeErr end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cfg = ctx.config or {}
  if lactssl.cfg.string(cfg, "beget_username", "") == "" or lactssl.cfg.string(cfg, "beget_password", "") == "" then
    return nil, "beget username and password are required"
  end
  local challenge = lactssl.record.get(ctx)
  local records, err = txt_records(cfg, challenge.fqdn)
  if not records then return nil, err end
  local remaining = {}
  for _, record in ipairs(records) do
    local value = record.txtdata
    if value == nil or value == "" then value = record.value end
    if value ~= challenge.value then remaining[#remaining + 1] = normalize(record) end
  end
  local _, changeErr = change(cfg, challenge.fqdn, remaining)
  if changeErr then return nil, changeErr end
  return true
end

return plugin
