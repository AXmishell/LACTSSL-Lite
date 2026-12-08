-- lactssl-plugin-files: {"i18n.json":"3dabd8884fc8830eed032135317312232cfbdc0a1724fddcbb7d57e3afb67e39","plugin.json":"e7023ddffb61fe430122f5a23375f7124362d241178a82a373704048fcc35bd8"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "smtp",
  name = "SMTP",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "deployer", version = "1", methods = { "deploy" } },
  },
  permissions = { "smtp" },
  metadata = {
    deployers = {
      {
        deploy_fields = {
          {
            help_key = "meta.field.mail_to.help",
            key = "to",
            label = "",
            label_key = "meta.field.mail_to.label",
            required = true,
            type = "text",
          },
          {
            help_key = "meta.field.mail_subject.help",
            key = "subject",
            label = "",
            label_key = "meta.field.mail_subject.label",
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
            default = "465",
            key = "port",
            label = "",
            label_key = "meta.field.service_port.label",
            type = "number",
          },
          {
            key = "user",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "password",
            label = "",
            label_key = "meta.field.password.label",
            secret = true,
            type = "password",
          },
          {
            key = "from",
            label = "",
            label_key = "meta.field.mail_from.label",
            placeholder_key = "meta.field.mail_from.placeholder",
            required = true,
            type = "text",
          },
          {
            default = "tls",
            key = "tls",
            label = "",
            label_key = "meta.field.smtp_tls.label",
            options = {
              {
                label = "",
                label_key = "meta.field.smtp_tls.option.none",
                value = "none",
              },
              {
                label = "",
                label_key = "meta.field.smtp_tls.option.starttls",
                value = "starttls",
              },
              {
                label = "",
                label_key = "meta.field.smtp_tls.option.tls",
                value = "tls",
              },
            },
            type = "select",
          },
          {
            default = "false",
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
        id = "smtp",
        name = "SMTP",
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
