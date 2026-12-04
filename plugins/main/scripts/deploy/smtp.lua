local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "SMTP",
  version = "1.0.0",
  deployers = {
    {
      id = "smtp",
      name = "SMTP",
      fields = {
        { key = "host", label_key = "meta.field.host.label", type = "text", required = true, placeholder_key = "meta.field.host.placeholder" },
        { key = "port", label_key = "meta.field.service_port.label", type = "number", default = "465" },
        { key = "user", label_key = "meta.field.username.label", type = "text" },
        { key = "password", label_key = "meta.field.password.label", type = "password", secret = true },
        { key = "from", label_key = "meta.field.mail_from.label", type = "text", required = true, placeholder_key = "meta.field.mail_from.placeholder" },
        {
          key = "tls",
          label_key = "meta.field.smtp_tls.label",
          type = "select",
          default = "tls",
          options = {
            { value = "none", label_key = "meta.field.smtp_tls.option.none" },
            { value = "starttls", label_key = "meta.field.smtp_tls.option.starttls" },
            { value = "tls", label_key = "meta.field.smtp_tls.option.tls" },
          },
        },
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
      deploy_fields = {
        { key = "to", label_key = "meta.field.mail_to.label", type = "text", required = true, help_key = "meta.field.mail_to.help" },
        { key = "subject", label_key = "meta.field.mail_subject.label", type = "text", help_key = "meta.field.mail_subject.help" },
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
  local from = lactssl.cfg.string(cfg, "from", "")
  local to = lactssl.cfg.string(cfg, "to", "")
  if host == "" or from == "" then return nil, "smtp host and from are required" end
  if to == "" then return nil, "smtp recipients are required" end
  local cert = ctx.certificate or {}
  return lactssl.smtp.send_cert({
    host = host,
    port = lactssl.cfg.int(cfg, "port", 465),
    user = lactssl.cfg.string(cfg, "user", ""),
    password = lactssl.cfg.string(cfg, "password", ""),
    from = from,
    to = to,
    subject = lactssl.cfg.string(cfg, "subject", ""),
    tls = lactssl.cfg.string(cfg, "tls", "tls"),
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
    certificate = {
      domain = cert.domain or "",
      domains = cert.domains or lactssl.json.array({}),
      cert_pem = cert.cert_pem or "",
      fullchain_pem = cert.fullchain_pem or "",
      key_pem = cert.key_pem or "",
      not_after = cert.not_after or "",
    },
  })
end

return plugin
