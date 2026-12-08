-- lactssl-plugin-files: {"i18n.json":"d4da38a7d61ead4327bbe292750a9b2bd975955597c9d661d177c93147c715c5","plugin.json":"d7652b1d8b2b37faf4cf10a9cc3fa15787aeae2c77260b582e49293dd4de5961"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "doge",
  name = "DogeCloud",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "deployer", version = "1", methods = { "deploy" } },
  },
  permissions = { "network:http", "network:https", "network:private" },
  metadata = {
    deployers = {
      {
        deploy_fields = {
          {
            help_key = "meta.field.domains.help",
            key = "domains",
            label = "",
            label_key = "meta.field.domains.label",
            type = "text",
          },
          {
            help_key = "meta.field.cert_name.help",
            key = "cert_name",
            label = "",
            label_key = "meta.field.cert_name.label",
            type = "text",
          },
          {
            default = "false",
            help_key = "meta.field.doge_ignore_error.help",
            key = "ignore_error",
            label = "",
            label_key = "meta.field.doge_ignore_error.label",
            type = "switch",
          },
        },
        fields = {
          {
            help_key = "meta.field.doge_key.help",
            key = "access_key",
            label = "",
            label_key = "meta.field.access_key.label",
            required = true,
            type = "text",
          },
          {
            key = "secret_key",
            label = "",
            label_key = "meta.field.secret_key.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "doge",
        name = "DogeCloud",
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

local function cert_domains(cert)
  local seen, out = {}, {}
  local function add(value)
    value = string.lower(lactssl.util.trim(value or ""))
    if value ~= "" and not seen[value] then
      seen[value] = true
      out[#out + 1] = value
    end
  end
  add(cert.domain)
  for _, value in ipairs(cert.domains or {}) do add(value) end
  return out
end

local function clean_name(value)
  value = string.lower(lactssl.util.trim(value or ""))
  value = string.gsub(value, "[^a-z0-9]+", "-")
  value = string.gsub(value, "^-+", "")
  value = string.gsub(value, "-+$", "")
  return value
end

local function doge_request(cfg, api_path, params, ignore_null_code)
  local accessKey = lactssl.cfg.string(cfg, "access_key", "")
  local secretKey = lactssl.cfg.string(cfg, "secret_key", "")
  local body = lactssl.encoding.form_encode(params)
  local sign = lactssl.crypto.hmac_sha1(secretKey, api_path .. "\n" .. body)
  local response, err = lactssl.http.request({
    method = "POST",
    url = "https://api.dogecloud.com" .. api_path,
    headers = {
      ["Authorization"] = "TOKEN " .. accessKey .. ":" .. sign,
    },
    body = body,
    content_type = "application/x-www-form-urlencoded",
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local result = lactssl.json.decode(response.body)
  if type(result) ~= "table" then
    return nil, "doge returned invalid JSON"
  end
  if result.code == nil and ignore_null_code then
    return result.data, nil
  end
  if not response.ok or (result.code ~= nil and result.code ~= 200) then
    if result.msg and result.msg ~= "" then
      return nil, "doge error: " .. tostring(result.msg)
    end
    return nil, "doge returned HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
  end
  return result.data, nil
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local accessKey = lactssl.cfg.string(cfg, "access_key", "")
  local secretKey = lactssl.cfg.string(cfg, "secret_key", "")
  if accessKey == "" or secretKey == "" then
    return nil, "doge access_key and secret_key are required"
  end
  local cert = ctx.certificate or {}
  local domains = lactssl.cfg.list(cfg, "domains")
  if #domains == 0 then domains = cert_domains(cert) end
  if #domains == 0 then return nil, "no CDN domains to bind" end

  local name = lactssl.cfg.string(cfg, "cert_name", "")
  if name == "" then
    local first = cert_domains(cert)[1] or "certificate"
    name = "lactssl-" .. clean_name(first) .. "-" .. lactssl.time.format(lactssl.time.now(), "20060102150405")
  end

  local data, err = doge_request(cfg, "/cdn/cert/upload.json", {
    note = name,
    cert = cert.fullchain_pem or "",
    private = cert.key_pem or "",
  }, false)
  if err then return nil, err end
  local certID = type(data) == "table" and data.id or nil
  if not certID or tonumber(certID) <= 0 then
    return nil, "doge did not return a certificate id"
  end

  local ignore = lactssl.cfg.bool(cfg, "ignore_error")
  local errors = {}
  for _, domain in ipairs(domains) do
    local _, bindErr = doge_request(cfg, "/cdn/cert/bind.json", {
      id = tostring(certID),
      domain = domain,
    }, ignore)
    if bindErr then errors[#errors + 1] = domain .. ": " .. bindErr end
  end
  if #errors > 0 then
    return nil, "partial failed: " .. table.concat(errors, "; ")
  end
  return true
end

return plugin
