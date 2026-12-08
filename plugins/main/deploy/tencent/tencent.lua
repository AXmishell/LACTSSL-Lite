-- lactssl-plugin-files: {"i18n.json":"48828b8b67b278919d1ab37fc42f8b87f8f2b5a6aa6450021a4dc7b6855b7a51","icon.svg":"afa84fe35a415d7b2db599ec3083287c77d003dec09932151b62a04507f3dc07","plugin.json":"c8e0d4e8896fb0dd1db30ae20b896e2505a5255b67a5c3a364d66be3aac1dac8"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "tencent",
  name = "Tencent Cloud",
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
                label_key = "meta.field.deploy_target.option.cos",
                value = "cos",
              },
              {
                label = "",
                label_key = "meta.field.deploy_target.option.teo",
                value = "teo",
              },
              {
                label = "",
                label_key = "meta.field.deploy_target.option.waf",
                value = "waf",
              },
            },
            type = "select",
          },
          {
            help_key = "meta.field.tencent_domains.help",
            key = "domains",
            label = "",
            label_key = "meta.field.tencent_domains.label",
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
            key = "bucket",
            label = "",
            label_key = "meta.field.bucket.label",
            required = true,
            show_if = {
              key = "target",
              value = "cos",
            },
            type = "text",
          },
          {
            key = "region",
            label = "",
            label_key = "meta.field.region.label",
            placeholder_key = "meta.field.region.placeholder",
            required = true,
            show_if = {
              key = "target",
              value = "cos",
            },
            type = "text",
          },
        },
        fields = {
          {
            key = "secret_id",
            label = "",
            label_key = "meta.field.secret_id.label",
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
          {
            default = "false",
            help_key = "meta.field.tencent_intl.help",
            key = "intl",
            label = "",
            label_key = "meta.field.tencent_intl.label",
            type = "switch",
          },
        },
        id = "tencent",
        name = "Tencent Cloud",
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

local function tc3_call(secret_id, secret_key, token, endpoint, service, region, action, version, payload)
  local body = lactssl.json.encode(payload or lactssl.json.object({}))
  local host = string.match(endpoint, "^https?://([^/]+)")
  if not host then return nil, "invalid endpoint: " .. tostring(endpoint) end
  local timestamp = math.floor(lactssl.time.now())
  local date = lactssl.time.format_utc(timestamp, "20060102")
  local content_type = "application/json; charset=utf-8"
  local canonical_headers = "content-type:" .. content_type .. "\nhost:" .. host .. "\n"
  local signed_headers = "content-type;host"
  local canonical_request = "POST\n/\n\n" .. canonical_headers .. "\n" .. signed_headers .. "\n" .. lactssl.crypto.sha256(body)
  local scope = date .. "/" .. service .. "/tc3_request"
  local string_to_sign = "TC3-HMAC-SHA256\n" .. tostring(timestamp) .. "\n" .. scope .. "\n" .. lactssl.crypto.sha256(canonical_request)
  local k_date = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256("TC3" .. secret_key, date))
  local k_service = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(k_date, service))
  local k_signing = lactssl.encoding.hex_decode(lactssl.crypto.hmac_sha256(k_service, "tc3_request"))
  local signature = lactssl.crypto.hmac_sha256(k_signing, string_to_sign)
  local headers = {
    ["Content-Type"] = content_type,
    ["X-TC-Action"] = action,
    ["X-TC-Version"] = version,
    ["X-TC-Timestamp"] = tostring(timestamp),
    ["Authorization"] = "TC3-HMAC-SHA256 Credential=" .. secret_id .. "/" .. scope .. ", SignedHeaders=" .. signed_headers .. ", Signature=" .. signature,
  }
  if region and region ~= "" then headers["X-TC-Region"] = region end
  if token and token ~= "" then headers["X-TC-Token"] = token end
  local response, err = lactssl.http.request({
    method = "POST",
    url = string.gsub(endpoint, "/+$", "") .. "/",
    headers = headers,
    body = body,
    content_type = content_type,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local raw = tostring(response and response.body or "")
  local data, decode_err = lactssl.json.decode(raw)
  local envelope = type(data) == "table" and data.Response or nil
  if type(envelope) ~= "table" then
    return nil, "invalid JSON response: " .. lactssl.util.truncate_utf8(raw, 300)
  end
  if envelope.Error then
    return nil, tostring(envelope.Error.Code or "Error") .. ": " .. tostring(envelope.Error.Message or "")
  end
  if not response.ok then
    return nil, "HTTP " .. tostring(response.status) .. ": " .. lactssl.util.truncate_utf8(raw, 300)
  end
  return envelope
end

local function call(cfg, region, action, payload)
  local endpoint = "https://ssl.tencentcloudapi.com"
  if lactssl.cfg.bool(cfg, "intl") then endpoint = "https://ssl.intl.tencentcloudapi.com" end
  local data, err = tc3_call(
    lactssl.cfg.string(cfg, "secret_id", ""),
    lactssl.cfg.string(cfg, "secret_key", ""),
    nil,
    endpoint,
    "ssl",
    region or "",
    action,
    "2019-12-05",
    payload
  )
  if err then return nil, err end
  return data, nil
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local secretID = lactssl.cfg.string(cfg, "secret_id", "")
  local secretKey = lactssl.cfg.string(cfg, "secret_key", "")
  if secretID == "" or secretKey == "" then return nil, "tencent secret_id and secret_key are required" end
  local target = lactssl.cfg.string(cfg, "target", "cdn")
  if target == "" then target = "cdn" end
  local region = lactssl.cfg.string(cfg, "region", "")
  local cert = ctx.certificate or {}
  local domains = lactssl.cfg.list(cfg, "domains")
  if #domains == 0 then domains = cert_domains(cert) end
  if #domains == 0 then return nil, "no tencent domains selected" end
  if target == "cos" then
    if region == "" then return nil, "tencent COS region is required" end
    if lactssl.cfg.string(cfg, "bucket", "") == "" then return nil, "tencent COS bucket is required" end
  end
  local name = lactssl.cfg.string(cfg, "cert_name", "")
  if name == "" then
    local first = cert_domains(cert)[1] or "certificate"
    name = "lactssl-" .. string.gsub(first, "[^a-z0-9]+", "-") .. "-" .. lactssl.time.format(lactssl.time.now(), "20060102150405")
  end
  local uploaded, err = call(cfg, region, "UploadCertificate", {
    CertificatePublicKey = cert.fullchain_pem or "",
    CertificatePrivateKey = cert.key_pem or "",
    Alias = name,
  })
  if err then return nil, err end
  local certID = type(uploaded) == "table" and uploaded.CertificateId or nil
  if not certID or certID == "" then return nil, "tencent did not return a certificate id" end

  local instances = {}
  for _, domain in ipairs(domains) do
    if target == "cos" then
      instances[#instances + 1] = region .. "|" .. lactssl.cfg.string(cfg, "bucket", "") .. "|" .. domain
    elseif target == "cdn" then
      instances[#instances + 1] = domain .. "|on"
    else
      instances[#instances + 1] = domain
    end
  end
  local _, deployErr = call(cfg, region, "DeployCertificateInstance", {
    CertificateId = certID,
    ResourceType = target,
    Status = 1,
    InstanceIdList = instances,
  })
  if deployErr then return nil, deployErr end
  return true
end

return plugin
