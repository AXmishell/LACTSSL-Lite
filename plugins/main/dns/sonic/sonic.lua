-- lactssl-plugin-files: {"i18n.json":"2f8377927c08d5870b9b211919c7c259d197346c605bc1a38b14295c2477d6ee","plugin.json":"9c0aec0c4261ade7893d0f33d36816344b55c19392c7c2f335d5201b21d8eb87"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "sonic",
  name = "Sonic",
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
            key = "sonic_user_id",
            label = "User ID",
            required = true,
            type = "text",
          },
          {
            key = "sonic_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "sonic",
        name = "Sonic",
      },
    },
  },
}

local BASE_URL = "https://public-api.sonic.net/dyndns"
local TTL = 120

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function describe(response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return body
end

local function credentials(ctx)
  local cfg = (ctx and ctx.config) or {}
  local user_id = trim(lactssl.cfg.string(cfg, "sonic_user_id", ""))
  local api_key = trim(lactssl.cfg.string(cfg, "sonic_api_key", ""))
  if user_id == "" or api_key == "" then
    return nil, nil, "sonic user ID and API key are required"
  end
  return user_id, api_key
end

local function set_record(ctx, fqdn, value)
  local user_id, api_key, err = credentials(ctx)
  if not user_id then return nil, err end

  local response, requestErr = lactssl.http.request({
    method = "PUT",
    url = BASE_URL .. "/host",
    headers = { ["Accept"] = "application/json" },
    json = {
      userid = user_id,
      apikey = api_key,
      hostname = strip_dot(fqdn),
      value = value,
      ttl = TTL,
      type = "TXT",
    },
    timeout_ms = 30000,
  })
  if requestErr then return nil, requestErr end
  if not response.ok then
    return nil, "sonic update record failed: " .. describe(response)
  end

  local data, decodeErr = lactssl.json.decode(response.body or "")
  if decodeErr or type(data) ~= "table" then
    return nil, "sonic update record returned invalid JSON"
  end
  local result = tonumber(data.result) or 0
  if result ~= 200 then
    return nil, "sonic update record failed: code " .. tostring(result)
      .. ", " .. tostring(data.message or "")
  end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local ok, err = set_record(ctx, challenge.fqdn, challenge.value)
  if not ok then return nil, err end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  -- Sonic 没有删除接口：与 lego 一致，把 TXT 值改写为 "_"。
  local ok, err = set_record(ctx, challenge.fqdn, "_")
  if not ok then return nil, err end
  return true
end

return plugin
