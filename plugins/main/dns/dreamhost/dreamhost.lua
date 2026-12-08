-- lactssl-plugin-files: {"i18n.json":"c48372d0b3a2a63f108f04e5e502153deb037f2227947e948feeda712f0dfc4a","plugin.json":"01963c1e942b15e941a930dc5e967a7166bf0b30b246e4e2ccf0c8c6fbe49029"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "dreamhost",
  name = "DreamHost",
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
            key = "dreamhost_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "dreamhost",
        name = "DreamHost",
      },
    },
  },
}

local endpoint = "https://api.dreamhost.com"

local function unfqdn(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function api_key(ctx)
  return lactssl.cfg.string(ctx.config or {}, "dreamhost_api_key", "")
end

local function describe(response)
  local text = lactssl.util.trim(response.body or "")
  if text == "" then return "HTTP " .. tostring(response.status) end
  return lactssl.util.truncate_utf8(text, 300)
end

-- DreamHost 用 dns-add_record / dns-remove_record 直接操作完整主机名。
local function update(ctx, command, ignore_missing)
  local key = api_key(ctx)
  if key == "" then return nil, "dreamhost api key is required" end

  local challenge = lactssl.record.get(ctx)
  local response, err = lactssl.http.request({
    method = "GET",
    url = endpoint,
    query = {
      key = key,
      cmd = command,
      format = "json",
      record = unfqdn(challenge.fqdn),
      type = "TXT",
      value = challenge.value,
      comment = "Managed By LACTSSL-Lite",
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "dreamhost " .. command .. " failed: " .. describe(response)
  end

  local data = lactssl.json.decode(response.body or "")
  if type(data) ~= "table" then
    return nil, "dreamhost " .. command .. " returned invalid JSON: " .. describe(response)
  end
  if string.lower(tostring(data.result or "")) == "error" then
    local message = tostring(data.data or "")
    if ignore_missing then
      local lower = string.lower(message)
      if string.find(lower, "no such record", 1, true) or string.find(lower, "not found", 1, true)
        or string.find(lower, "does not exist", 1, true) then
        return true
      end
    end
    return nil, "dreamhost " .. command .. " failed: " .. message
  end

  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  return update(ctx, "dns-add_record", false)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  return update(ctx, "dns-remove_record", true)
end

return plugin
