-- lactssl-plugin-files: {"i18n.json":"846f14c92db455de0972f8acfe5f721fa925e62a41cfcd69c9c0aadfb3151421","plugin.json":"15fc5f38e34277000372a6a3ab77aabbff1b63d154d70c0d6ae7b1ba28a80586"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "efficientip",
  name = "Efficient IP",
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
            key = "efficientip_username",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "efficientip_password",
            label = "",
            label_key = "meta.field.password.label",
            secret = true,
            type = "password",
          },
          {
            key = "efficientip_hostname",
            label = "Hostname",
            type = "text",
          },
          {
            key = "efficientip_dns_name",
            label = "DNS Name",
            type = "text",
          },
          {
            key = "efficientip_view_name",
            label = "View Name",
            type = "text",
          },
          {
            key = "efficientip_insecure_skip_verify",
            label = "Insecure Skip Verify",
            type = "text",
          },
        },
        id = "efficientip",
        name = "Efficient IP",
      },
    },
  },
}

local ttl = 300

local function unfqdn(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(text, 300)
end

local function settings(ctx)
  local config = ctx.config or {}
  local username = lactssl.cfg.string(config, "efficientip_username", "")
  local password = lactssl.cfg.string(config, "efficientip_password", "")
  local hostname = lactssl.cfg.string(config, "efficientip_hostname", "")
  local dns_name = lactssl.cfg.string(config, "efficientip_dns_name", "")
  if username == "" or password == "" or hostname == "" or dns_name == "" then
    return nil, "efficientip username, password, hostname and dns name are required"
  end
  hostname = string.gsub(hostname, "^https?://", "")
  hostname = string.gsub(hostname, "/+$", "")
  hostname = string.gsub(hostname, "/rest$", "")
  return {
    username = username,
    password = password,
    base_url = "https://" .. hostname .. "/rest",
    dns_name = dns_name,
    view_name = lactssl.cfg.string(config, "efficientip_view_name", ""),
    skip_verify = lactssl.cfg.bool(config, "efficientip_insecure_skip_verify"),
  }
end

local function request(ctx, method, path, payload, query)
  local conf, confErr = settings(ctx)
  if not conf then return nil, confErr end
  local options = {
    method = method,
    url = conf.base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = lactssl.util.basic_auth(conf.username, conf.password),
      ["cache-control"] = "no-cache",
    },
    skip_verify = conf.skip_verify,
    timeout_ms = 30000,
  }
  if query then options.query = query end
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local conf, confErr = settings(ctx)
  if not conf then return nil, confErr end

  local challenge = lactssl.record.get(ctx)
  local name = unfqdn(challenge.fqdn)

  local response, err = request(ctx, "POST", "/dns_rr_add", {
    rr_name = name,
    rr_type = "TXT",
    value1 = challenge.value,
    dns_name = conf.dns_name,
    dnsview_name = conf.view_name,
    ttl = tostring(ttl),
  }, nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "efficientip add record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local conf, confErr = settings(ctx)
  if not conf then return nil, confErr end

  local challenge = lactssl.record.get(ctx)
  local name = unfqdn(challenge.fqdn)

  local query = {
    rr_name = name,
    rr_type = "TXT",
    rr_value1 = challenge.value,
    dns_name = conf.dns_name,
  }
  if conf.view_name ~= "" then query.dnsview_name = conf.view_name end

  local response, err = request(ctx, "DELETE", "/dns_rr_delete", nil, query)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    local message = describe(response)
    local lower = string.lower(message)
    if string.find(lower, "not found", 1, true)
      or string.find(lower, "does not exist", 1, true)
      or string.find(lower, "unknown", 1, true) then
      return true
    end
    return nil, "efficientip delete record failed: " .. message
  end
  return true
end

return plugin
