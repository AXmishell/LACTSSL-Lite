-- lactssl-plugin-files: {"i18n.json":"856ba90eccfa661929aebfe325a2200c56a187804cb23a2927167656b45c3d74","plugin.json":"8358a697624075f8f5c0128fe48baceda9558347d2b68c264650656fb2809278"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "volcengine",
  name = "Volcengine CDN",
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
            default = "cdn",
            help_key = "meta.field.deploy_target.help",
            key = "target",
            label = "",
            label_key = "meta.field.deploy_target.label",
            options = {
              {
                label = "",
                label_key = "meta.field.deploy_target.option.cdn",
                value = "cdn",
              },
              {
                label = "",
                label_key = "meta.field.deploy_target.option.dcdn",
                value = "dcdn",
              },
            },
            type = "select",
          },
          {
            default = "cn-north-1",
            help_key = "meta.field.region.help.volcengine",
            key = "region",
            label = "",
            label_key = "meta.field.region.label",
            placeholder_key = "meta.field.region.placeholder.volcengine",
            type = "text",
          },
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
        },
        fields = {
          {
            key = "access_key_id",
            label = "",
            label_key = "meta.field.access_key_id.label",
            required = true,
            type = "text",
          },
          {
            key = "secret_access_key",
            label = "",
            label_key = "meta.field.secret_access_key.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "volcengine",
        name = "Volcengine CDN",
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

local function volc_call(access_key, secret_key, endpoint, region, service, action, version, payload)
  local body = lactssl.json.encode(payload or lactssl.json.object({}))
  local host = string.match(endpoint, "^https?://([^/]+)")
  if not host then return nil, "invalid endpoint: " .. tostring(endpoint) end
  local query = "Action=" .. lactssl.encoding.rfc3986_encode(action, true) ..
    "&Version=" .. lactssl.encoding.rfc3986_encode(version, true)
  local date = lactssl.time.format_utc(lactssl.time.now(), "20060102T150405Z")
  local short_date = string.sub(date, 1, 8)
  local payload_hash = lactssl.crypto.sha256(body)
  local content_type = "application/json"
  local signed_headers = "content-type;host;x-content-sha256;x-date"
  local canonical_headers =
    "content-type:" .. content_type .. "\n" ..
    "host:" .. host .. "\n" ..
    "x-content-sha256:" .. payload_hash .. "\n" ..
    "x-date:" .. date .. "\n"
  local canonical_request = "POST\n/\n" .. query .. "\n" .. canonical_headers .. "\n" .. signed_headers .. "\n" .. payload_hash
  local scope = short_date .. "/" .. region .. "/" .. service .. "/request"
  local string_to_sign = "HMAC-SHA256\n" .. date .. "\n" .. scope .. "\n" .. lactssl.crypto.sha256(canonical_request)
  local k_date = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(secret_key, short_date))
  local k_region = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(k_date, region))
  local k_service = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(k_region, service))
  local k_signing = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(k_service, "request"))
  local signature = lactssl.crypto.hmac_sha256(k_signing, string_to_sign)
  local headers = {
    ["Content-Type"] = content_type,
    ["X-Date"] = date,
    ["X-Content-Sha256"] = payload_hash,
    ["Authorization"] = "HMAC-SHA256 Credential=" .. access_key .. "/" .. scope ..
      ", SignedHeaders=" .. signed_headers .. ", Signature=" .. signature,
  }
  local response, err = lactssl.http.request({
    method = "POST",
    url = string.gsub(endpoint, "/+$", "") .. "/?" .. query,
    headers = headers,
    body = body,
    content_type = content_type,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local raw = tostring(response and response.body or "")
  local data, decode_err = lactssl.json.decode(raw)
  if type(data) ~= "table" then
    return nil, "invalid JSON response: " .. lactssl.util.truncate_utf8(raw, 300)
  end
  local meta = data.ResponseMetadata
  if type(meta) == "table" and meta.Error then
    return nil, tostring(meta.Error.Code or "Error") .. ": " .. tostring(meta.Error.Message or "")
  end
  if not response.ok then
    return nil, "HTTP " .. tostring(response.status) .. ": " .. lactssl.util.truncate_utf8(raw, 300)
  end
  return data.Result
end

local function call(cfg, region, service, version, endpoint, action, payload)
  return volc_call(
    lactssl.cfg.string(cfg, "access_key_id", ""),
    lactssl.cfg.string(cfg, "secret_access_key", ""),
    endpoint,
    region,
    service,
    action,
    version,
    payload
  )
end

local function duplicate_cert_id(message)
  if not message then return nil end
  local match = string.match(message, "ID为%s*([A-Za-z0-9_-]+)")
  if not match then match = string.match(message, "ID is%s*([A-Za-z0-9_-]+)") end
  return match
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local accessKey = lactssl.cfg.string(cfg, "access_key_id", "")
  local secretKey = lactssl.cfg.string(cfg, "secret_access_key", "")
  if accessKey == "" or secretKey == "" then return nil, "volcengine access_key_id and secret_access_key are required" end
  local target = lactssl.cfg.string(cfg, "target", "cdn")
  if target == "" then target = "cdn" end
  local region = lactssl.cfg.string(cfg, "region", "cn-north-1")
  if region == "" then region = "cn-north-1" end
  local cert = ctx.certificate or {}
  local domains = lactssl.cfg.list(cfg, "domains")
  if #domains == 0 then domains = cert_domains(cert) end
  if #domains == 0 then return nil, "no volcengine domains selected" end
  local name = lactssl.cfg.string(cfg, "cert_name", "")
  if name == "" then
    local first = cert_domains(cert)[1] or "certificate"
    name = "lactssl-" .. string.gsub(first, "[^a-z0-9]+", "-") .. "-" .. lactssl.time.format(lactssl.time.now(), "20060102150405")
  end

  local uploaded, err = call(cfg, region, "cdn", "2021-03-01", "https://cdn.volcengineapi.com", "AddCertificate", {
    Source = "volc_cert_center",
    CertType = "server_cert",
    Certificate = cert.fullchain_pem or "",
    PrivateKey = cert.key_pem or "",
    EncryType = "inter_cert",
    Repeatable = false,
    Desc = name,
  })
  local certID = type(uploaded) == "table" and uploaded.CertId or nil
  if err then
    local existing = duplicate_cert_id(err)
    if existing then certID = existing else return nil, err end
  end
  if not certID or certID == "" then return nil, "volcengine did not return a certificate id" end

  local errors = {}
  for _, domain in ipairs(domains) do
    if target == "dcdn" then
      local _, deployErr = call(cfg, region, "dcdn", "2021-04-01", "https://dcdn.volcengineapi.com", "CreateCertBind", {
        CertId = certID,
        DomainNames = { domain },
      })
      if deployErr then errors[#errors + 1] = domain .. ": " .. deployErr end
    else
      local _, deployErr = call(cfg, region, "cdn", "2021-03-01", "https://cdn.volcengineapi.com", "UpdateCdnConfig", {
        Domain = domain,
        HTTPS = {
          CertInfo = { CertId = certID },
          Switch = true,
        },
      })
      if deployErr then errors[#errors + 1] = domain .. ": " .. deployErr end
    end
  end
  if #errors > 0 then return nil, "partial failed: " .. table.concat(errors, "; ") end
  return true
end

return plugin
