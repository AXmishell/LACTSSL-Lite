-- lactssl-plugin-files: {"i18n.json":"26f86da2692ea2ca399ed7a469f1d3ce244673f2526c5d27b223139e111d632c","plugin.json":"b59ce4cdb9439d7235ae64fb724579b26b1dace1ac2ce814f870fdd9b46f9c1d"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "mailinabox",
  name = "Mail-in-a-Box",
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
            key = "mailinabox_base_url",
            label = "",
            label_key = "meta.field.base_url.label",
            required = true,
            type = "text",
          },
          {
            key = "mailinabox_email",
            label = "",
            label_key = "meta.field.email.label",
            required = true,
            type = "text",
          },
          {
            key = "mailinabox_password",
            label = "",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "mailinabox",
        name = "Mail-in-a-Box",
      },
    },
  },
}

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return string.gsub(trim(value), "%.$", "")
end

local function fail(prefix, response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  return nil, prefix .. ": HTTP " .. tostring(response and response.status or 0) .. " " .. body
end

local function config_of(ctx)
  local config = ctx.config or {}
  local base = trim(lactssl.cfg.string(config, "mailinabox_base_url", ""))
  local email = lactssl.cfg.string(config, "mailinabox_email", "")
  local password = lactssl.cfg.string(config, "mailinabox_password", "")
  if base == "" then return nil, nil, nil, "mailinabox base_url is required" end
  if email == "" or password == "" then
    return nil, nil, nil, "mailinabox email and password are required"
  end
  return (string.gsub(base, "/+$", "")), email, password
end

local function endpoint(base, fqdn)
  return base .. "/admin/dns/custom/" .. lactssl.encoding.url_path_escape(fqdn) .. "/TXT"
end

local function auth_headers(email, password)
  return {
    ["Authorization"] = lactssl.util.basic_auth(email, password),
    ["Accept"] = "application/json",
  }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local base, email, password, configErr = config_of(ctx)
  if not base then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)

  local response, err = lactssl.http.request({
    method = "POST",
    url = endpoint(base, fqdn),
    headers = auth_headers(email, password),
    body = challenge.value,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("mailinabox add record failed", response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local base, email, password, configErr = config_of(ctx)
  if not base then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)

  local response, err = lactssl.http.request({
    method = "DELETE",
    url = endpoint(base, fqdn),
    headers = auth_headers(email, password),
    body = challenge.value,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if response.ok then return true end
  if response.status == 404 then return true end

  local body = string.lower(trim(response.body or ""))
  if string.find(body, "not found", 1, true) or string.find(body, "does not exist", 1, true) then
    lactssl.log.debug("mailinabox: record already absent for " .. fqdn)
    return true
  end
  return fail("mailinabox remove record failed", response)
end

return plugin
