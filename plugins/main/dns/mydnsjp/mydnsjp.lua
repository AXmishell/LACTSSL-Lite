-- lactssl-plugin-files: {"i18n.json":"50c03c06b5ddf2c383663122fdbf582b99c8a2ea1fad764b42b00060897529c7","plugin.json":"34376fcfa86c757b8cbde0d4e39d9e62769fc6656a1a5d8e115c6fc325f3760d"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "mydnsjp",
  name = "MyDNS.jp",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "dns.provider", version = "1", methods = { "present", "cleanup" } },
  },
  permissions = { "dns:write", "network:http", "network:https", "network:private" },
  metadata = {
    providers = {
      {
        fields = {
          {
            key = "mydnsjp_master_id",
            label = "Master ID",
            required = true,
            type = "text",
          },
          {
            key = "mydnsjp_password",
            label = "",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "mydnsjp",
        name = "MyDNS.jp",
      },
    },
  },
}

local base_url = "https://www.mydns.jp/directedit.html"

local function unfqdn(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(text, 300)
end

local function change(ctx, command)
  local config = ctx.config or {}
  local masterID = lactssl.cfg.string(config, "mydnsjp_master_id", "")
  local password = lactssl.cfg.string(config, "mydnsjp_password", "")
  if masterID == "" or password == "" then
    return nil, "mydnsjp master ID and password are required"
  end

  local challenge = lactssl.record.get(ctx)
  local domain = unfqdn(ctx.domain or "")
  if domain == "" then return nil, "mydnsjp domain is required" end

  local response, err = lactssl.http.request({
    method = "POST",
    url = base_url,
    headers = {
      ["Accept"] = "text/plain, */*",
      ["Authorization"] = lactssl.util.basic_auth(masterID, password),
    },
    form = {
      CERTBOT_DOMAIN = domain,
      CERTBOT_VALIDATION = challenge.value,
      EDIT_CMD = command,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end

  if command == "DELETE" and response.status == 404 then return true end
  if not response.ok then
    return nil, "mydnsjp " .. command:lower() .. " failed: " .. describe(response)
  end
  return true
end

function plugin.present(ctx)
  return change(ctx, "REGIST")
end

function plugin.cleanup(ctx)
  return change(ctx, "DELETE")
end

return plugin
