-- lactssl-plugin-files: {"i18n.json":"ea461aaa3e9abeb4cd7851e473054b617b50f8e33746ac756fd4e37f4f1fb71b","plugin.json":"b06b6a7088f0d61fd50ccc35db37e9a2df8b73251d30f3bdf29299d72daf085b"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "webhook",
  name = "Webhook",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "deployer", version = "1", methods = {"deploy"} },
  },
  permissions = { "network:https", "network:http" },
  metadata = {
    deployers = {
      {
        id = "webhook",
        name = "Webhook",
        fields = {
          {
            key = "url",
            label_key = "meta.field.url.label",
            type = "text",
            required = true,
            placeholder_key = "meta.field.url.placeholder",
          },
          { key = "auth_header", label_key = "meta.field.auth_header.label", type = "password", secret = true },
          {
            key = "skip_verify",
            label_key = "meta.field.skip_verify.label",
            type = "select",
            default = "false",
            options = {
              { value = "false", label_key = "meta.field.skip_verify.option.false" },
              { value = "true", label_key = "meta.field.skip_verify.option.true" },
            },
          },
        },
      },
    },
  },
}

local function merge(auth, config)
  local out = {}
  for key, value in pairs(auth or {}) do out[key] = value end
  for key, value in pairs(config or {}) do out[key] = value end
  return out
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local endpoint = lactssl.cfg.string(cfg, "url", "")
  if endpoint == "" then
    return nil, "webhook url is required"
  end
  local cert = ctx.certificate or {}
  local headers = {}
  local authHeader = lactssl.cfg.string(cfg, "auth_header", "")
  if authHeader ~= "" then headers["Authorization"] = authHeader end
  local response, err = lactssl.http.request({
    method = "POST",
    url = endpoint,
    headers = headers,
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
    json = {
      event = "certificate.deploy",
      domain = cert.domain or "",
      domains = cert.domains or lactssl.json.array({}),
      cert = cert.cert_pem or "",
      key = cert.key_pem or "",
      fullchain = cert.fullchain_pem or "",
      issuer = cert.issuer or "",
      serial = cert.serial or "",
      not_before = cert.not_before or "",
      not_after = cert.not_after or "",
    },
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "webhook returned HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
  end
  return true
end

return plugin
