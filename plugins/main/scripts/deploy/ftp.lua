local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "FTP / FTPS",
  version = "1.0.0",
  deployers = {
    {
      id = "ftp",
      name = "FTP / FTPS",
      fields = {
        { key = "host", label_key = "meta.field.host.label", type = "text", required = true, placeholder_key = "meta.field.host.placeholder" },
        { key = "port", label_key = "meta.field.ftp_port.label", type = "number", default = "21" },
        { key = "user", label_key = "meta.field.user.label", type = "text", required = true, placeholder_key = "meta.field.user.placeholder" },
        { key = "password", label_key = "meta.field.password.label", type = "password", secret = true, required = true },
        {
          key = "tls",
          label_key = "meta.field.ftp_tls.label",
          type = "select",
          default = "explicit",
          help_key = "meta.field.ftp_tls.help",
          options = {
            { value = "none", label_key = "meta.field.ftp_tls.option.none" },
            { value = "explicit", label_key = "meta.field.ftp_tls.option.explicit" },
            { value = "implicit", label_key = "meta.field.ftp_tls.option.implicit" },
          },
        },
        {
          key = "skip_verify",
          label_key = "meta.field.skip_verify.label",
          type = "select",
          default = "false",
          help_key = "meta.field.ftp_skip_verify.help",
          options = {
            { value = "false", label_key = "meta.field.skip_verify.option.false" },
            { value = "true", label_key = "meta.field.skip_verify.option.true" },
          },
        },
      },
      deploy_fields = {
        { key = "cert_path", label_key = "meta.field.remote_cert_path.label", type = "text", required = true, placeholder_key = "meta.field.remote_cert_path.placeholder" },
        { key = "key_path", label_key = "meta.field.remote_key_path.label", type = "text", required = true, placeholder_key = "meta.field.remote_key_path.placeholder" },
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
