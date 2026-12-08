-- lactssl-plugin-files: {"i18n.json":"836d9ac6364b8f96eedcd3ee358d55d9176458a12c3d55fd30a59082b2858e03","plugin.json":"88190fd99d016d7ca27108000411907e4800502cd58b0fd661a92e4f439b25bf"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "bindman",
  name = "Bindman",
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
            key = "bindman_manager_address",
            label = "Bindman Manager Address",
            required = true,
            type = "text",
          },
        },
        id = "bindman",
        name = "Bindman",
      },
    },
  },
}

local function describe(response)
  local body = lactssl.util.truncate_utf8(((response and response.body) or ""), 400)
  return "HTTP " .. tostring((response and response.status) or 0) .. " " .. tostring(body)
end

local function base_url(cfg)
  local address = lactssl.util.trim(lactssl.cfg.string(cfg, "bindman_manager_address", ""))
  if address == "" then return nil, "bindman manager address is required" end
  if not string.find(address, "://", 1, true) then
    return nil, "bindman manager address must include a scheme (for example http://host:port)"
  end
  return (string.gsub(address, "/+$", ""))
end

local function record_path(fqdn, record_type)
  return "/records/" .. lactssl.encoding.url_path_escape(fqdn) .. "/" .. lactssl.encoding.url_path_escape(record_type)
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local base, err = base_url(ctx.config or {})
  if not base then return nil, err end
  local challenge = lactssl.record.get(ctx)
  local response, httpErr = lactssl.http.request({
    method = "POST",
    url = base .. "/records",
    headers = { ["Accept"] = "application/json" },
    json = {
      name = challenge.fqdn,
      type = "TXT",
      value = challenge.value,
    },
    timeout_ms = 60000,
  })
  if httpErr then return nil, httpErr end
  if not response.ok then return nil, "bindman add record failed: " .. describe(response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local base, err = base_url(ctx.config or {})
  if not base then return nil, err end
  local challenge = lactssl.record.get(ctx)
  local response, httpErr = lactssl.http.request({
    method = "DELETE",
    url = base .. record_path(challenge.fqdn, "TXT"),
    headers = { ["Accept"] = "application/json" },
    timeout_ms = 60000,
  })
  if httpErr then return nil, httpErr end
  if not response.ok and response.status ~= 404 then
    return nil, "bindman remove record failed: " .. describe(response)
  end
  return true
end

return plugin
