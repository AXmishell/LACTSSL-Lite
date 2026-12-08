-- lactssl-plugin-files: {"i18n.json":"5bd82a543d1c90b2c6d3bd88ae4320ea42be1c2d5bc1ca9660332288c68f76d0","plugin.json":"4e58f5774b84ae85a462441a4bd1c97c5d12943e92c6f9f9714ead3c5a2d57b5"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "httpreq",
  name = "HTTP Request",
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
            key = "httpreq_endpoint",
            label = "Endpoint",
            type = "text",
          },
          {
            key = "httpreq_mode",
            label = "Mode",
            type = "text",
          },
          {
            key = "httpreq_username",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "httpreq_password",
            label = "",
            label_key = "meta.field.password.label",
            type = "password",
          },
        },
        id = "httpreq",
        name = "HTTP Request",
      },
    },
  },
}

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(text, 300)
end

local function settings(ctx)
  local config = ctx.config or {}
  local endpoint = lactssl.util.trim(lactssl.cfg.string(config, "httpreq_endpoint", ""))
  if endpoint == "" then return nil, "httpreq endpoint is required" end
  endpoint = string.gsub(endpoint, "/+$", "")
  return {
    endpoint = endpoint,
    mode = lactssl.cfg.string(config, "httpreq_mode", ""),
    username = lactssl.cfg.string(config, "httpreq_username", ""),
    password = lactssl.cfg.string(config, "httpreq_password", ""),
  }
end

local function payload_for(conf, ctx, record)
  if conf.mode == "RAW" then
    return lactssl.json.object({
      domain = ctx.domain,
      record_name = record.name or record.fqdn,
      record_type = record.type,
      record_value = record.value,
    })
  end
  return lactssl.json.object({
    fqdn = record.fqdn or record.name,
    value = record.value,
  })
end

local function send(conf, payload, action)
  local headers = {
    ["Accept"] = "application/json",
    ["Content-Type"] = "application/json",
  }
  if conf.username ~= "" and conf.password ~= "" then
    headers["Authorization"] = lactssl.util.basic_auth(conf.username, conf.password)
  end
  return lactssl.http.request({
    method = "POST",
    url = conf.endpoint .. "/" .. action,
    headers = headers,
    json = payload,
    timeout_ms = 30000,
  })
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local conf, conf_err = settings(ctx)
  if not conf then return nil, conf_err end

  local challenge = lactssl.record.get(ctx)
  local response, err = send(conf, payload_for(conf, ctx, challenge), "present")
  if err then return nil, err end
  if not response.ok then
    return nil, "httpreq present failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local conf, conf_err = settings(ctx)
  if not conf then return nil, conf_err end

  local challenge = lactssl.record.get(ctx)
  local response, err = send(conf, payload_for(conf, ctx, challenge), "cleanup")
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "httpreq cleanup failed: " .. describe(response)
  end
  return true
end

return plugin
