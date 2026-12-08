-- lactssl-plugin-files: {"i18n.json":"c59ce48a8b0295d9d158dc181e6b18f2464209a989781ef635593d3e239f1b36","plugin.json":"fb3573f81e69f128fa8e72edee9fb4d971123fbf8330dd3adcc26d6539bf7774"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "ddnss",
  name = "DDNSS",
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
            key = "ddnss_key",
            label = "Ddnss Key",
            required = true,
            type = "password",
          },
        },
        id = "ddnss",
        name = "DDNSS",
      },
    },
  },
}

local ENDPOINT = "https://ddnss.de/upd.php"

local function strip_dot(value)
  return string.gsub(lactssl.util.trim(tostring(value or "")), "%.$", "")
end

local function update(ctx, cleanup)
  local key = lactssl.cfg.string(ctx.config or {}, "ddnss_key", "")
  if key == "" then return nil, "ddnss key is required" end

  local challenge = lactssl.record.get(ctx)
  local query = {
    host = strip_dot(challenge.fqdn),
    key = key,
    txtm = cleanup and "2" or "1",
  }
  if not cleanup then query.txt = challenge.value end

  local response, err = lactssl.http.request({
    method = "GET",
    url = ENDPOINT,
    query = query,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "ddnss update failed: HTTP " .. tostring(response.status) .. " "
      .. lactssl.util.truncate_utf8(lactssl.util.trim(response.body), 300)
  end
  if not lactssl.util.contains(response.body, "Updated 1 hostname.") then
    return nil, "ddnss update failed: unexpected response "
      .. lactssl.util.truncate_utf8(lactssl.util.trim(response.body), 300)
  end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return update(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return update(ctx, true) end

return plugin
