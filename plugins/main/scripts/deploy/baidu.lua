local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "Baidu Cloud CDN",
  version = "1.0.0",
  deployers = {
    {
      id = "baidu_cdn",
      name = "Baidu Cloud CDN",
      fields = {
        { key = "access_key", label_key = "meta.field.access_key.label", type = "text", required = true },
        { key = "secret_key", label_key = "meta.field.secret_key.label", type = "password", secret = true, required = true },
      },
      deploy_fields = {
        { key = "domains", label_key = "meta.field.domains.label", type = "text", help_key = "meta.field.domains.help" },
        { key = "cert_name", label_key = "meta.field.cert_name.label", type = "text", help_key = "meta.field.cert_name.help" },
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

local function sign(accessKey, secretKey, method, path, body, contentType, date)
  local canonicalURI = "/" .. lactssl.encoding.rfc3986_encode(string.gsub(path, "^/+", ""), false)
  local canonicalHeaders = table.concat({
    "content-length:" .. lactssl.encoding.rfc3986_encode(tostring(#body), true),
    "content-type:" .. lactssl.encoding.rfc3986_encode(lactssl.util.trim(contentType), true),
    "host:" .. lactssl.encoding.rfc3986_encode("cdn.baidubce.com", true),
    "x-bce-date:" .. lactssl.encoding.rfc3986_encode(date, true),
  }, "\n")
  local signedHeaders = "content-length;content-type;host;x-bce-date"
  local canonicalRequest = method .. "\n" .. canonicalURI .. "\n\n" .. canonicalHeaders
  local signKeyInfo = "bce-auth-v1/" .. accessKey .. "/" .. date .. "/1800"
  local signKey = lactssl.crypto.hmac_sha256(secretKey, signKeyInfo)
  local signature = lactssl.crypto.hmac_sha256(signKey, canonicalRequest)
  return signKeyInfo .. "/" .. signedHeaders .. "/" .. signature
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local accessKey = lactssl.cfg.string(cfg, "access_key", "")
  local secretKey = lactssl.cfg.string(cfg, "secret_key", "")
  if accessKey == "" or secretKey == "" then
    return nil, "baidu access_key and secret_key are required"
  end
  local cert = ctx.certificate or {}
  local domains = lactssl.cfg.list(cfg, "domains")
  if #domains == 0 then domains = cert_domains(cert) end
  if #domains == 0 then return nil, "no CDN domains selected" end
  local name = lactssl.cfg.string(cfg, "cert_name", "")
  if name == "" then
    local first = cert_domains(cert)[1] or "certificate"
    local prefix = "lactssl-" .. string.gsub(first, "[^a-z0-9]+", "-")
    name = prefix .. "-" .. lactssl.time.format(lactssl.time.now(), "20060102150405")
  end

  local errors = {}
  for _, domain in ipairs(domains) do
    local payload = {
      certificate = {
        certName = name,
        certServerData = cert.fullchain_pem or "",
        certPrivateData = cert.key_pem or "",
        certLinkData = "",
      },
      httpsEnable = "ON",
    }
    local body = lactssl.json.encode(payload)
    local path = "v2/" .. domain .. "/certificates"
    local contentType = "application/json; charset=utf-8"
    local date = lactssl.time.format_utc(lactssl.time.now(), "2006-01-02T15:04:05Z")
    local authorization = sign(accessKey, secretKey, "PUT", path, body, contentType, date)
    local response, err = lactssl.http.request({
      method = "PUT",
      url = "https://cdn.baidubce.com/" .. lactssl.encoding.url_path_escape(domain) .. "/certificates",
      headers = {
        ["Content-Type"] = contentType,
        ["x-bce-date"] = date,
        ["Authorization"] = authorization,
      },
      body = body,
      content_type = contentType,
      timeout_ms = 30000,
    })
    if err then
      errors[#errors + 1] = domain .. ": " .. err
    elseif not response.ok then
      local message = response.body
      local result = lactssl.json.decode(response.body)
      if type(result) == "table" and result.code then
        message = tostring(result.code) .. ": " .. tostring(result.message)
      end
      errors[#errors + 1] = domain .. ": " .. tostring(message)
    end
  end
  if #errors > 0 then return nil, "partial failed: " .. table.concat(errors, "; ") end
  return true
end

return plugin
