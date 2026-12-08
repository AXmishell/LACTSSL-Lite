-- lactssl-plugin-files: {"i18n.json":"6ae9b452935e3ccd8c20a0281140ed15b69f3f59f0ee93396ef2a8bc777eaf7a","plugin.json":"313417dea062983e321386a2dd8d23585faab6cdd0e39d34149f90d1ddc474ce"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "ftp",
  name = "FTP / FTPS",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "deployer", version = "1", methods = { "deploy" } },
  },
  permissions = { "ftp" },
  metadata = {
    deployers = {
      {
        deploy_fields = {
          {
            key = "cert_path",
            label = "",
            label_key = "meta.field.remote_cert_path.label",
            placeholder_key = "meta.field.remote_cert_path.placeholder",
            required = true,
            type = "text",
          },
          {
            key = "key_path",
            label = "",
            label_key = "meta.field.remote_key_path.label",
            placeholder_key = "meta.field.remote_key_path.placeholder",
            required = true,
            type = "text",
          },
        },
        fields = {
          {
            key = "host",
            label = "",
            label_key = "meta.field.host.label",
            placeholder_key = "meta.field.host.placeholder",
            required = true,
            type = "text",
          },
          {
            default = "21",
            key = "port",
            label = "",
            label_key = "meta.field.ftp_port.label",
            type = "number",
          },
          {
            key = "user",
            label = "",
            label_key = "meta.field.user.label",
            placeholder_key = "meta.field.user.placeholder",
            required = true,
            type = "text",
          },
          {
            key = "password",
            label = "",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
          },
          {
            default = "explicit",
            help_key = "meta.field.ftp_tls.help",
            key = "tls",
            label = "",
            label_key = "meta.field.ftp_tls.label",
            options = {
              {
                label = "",
                label_key = "meta.field.ftp_tls.option.none",
                value = "none",
              },
              {
                label = "",
                label_key = "meta.field.ftp_tls.option.explicit",
                value = "explicit",
              },
              {
                label = "",
                label_key = "meta.field.ftp_tls.option.implicit",
                value = "implicit",
              },
            },
            type = "select",
          },
          {
            default = "false",
            help_key = "meta.field.ftp_skip_verify.help",
            key = "skip_verify",
            label = "",
            label_key = "meta.field.skip_verify.label",
            options = {
              {
                label = "",
                label_key = "meta.field.skip_verify.option.false",
                value = "false",
              },
              {
                label = "",
                label_key = "meta.field.skip_verify.option.true",
                value = "true",
              },
            },
            type = "select",
          },
        },
        id = "ftp",
        name = "FTP / FTPS",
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
  local host = lactssl.cfg.string(cfg, "host", "")
  local user = lactssl.cfg.string(cfg, "user", "")
  local password = lactssl.cfg.string(cfg, "password", "")
  if host == "" or user == "" then return nil, "ftp host and user are required" end
  if password == "" then return nil, "ftp password is required" end
  local cert = ctx.certificate or {}
  if lactssl.util.trim(cert.fullchain_pem or "") == "" or lactssl.util.trim(cert.key_pem or "") == "" then
    return nil, "certificate or private key is empty"
  end
  local certPath = lactssl.cfg.string(cfg, "cert_path", "")
  local keyPath = lactssl.cfg.string(cfg, "key_path", "")
  if certPath == "" or keyPath == "" then return nil, "ftp cert_path and key_path are required" end
  return lactssl.ftp.upload({
    host = host,
    port = lactssl.cfg.string(cfg, "port", "21"),
    user = user,
    password = password,
    tls = lactssl.cfg.string(cfg, "tls", "explicit"),
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
    files = {
      { remote = certPath, content = cert.fullchain_pem or "" },
      { remote = keyPath, content = cert.key_pem or "" },
    },
  })
end

return plugin
