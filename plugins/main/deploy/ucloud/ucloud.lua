-- lactssl-plugin-files: {"i18n.json":"b24420b0b9a2fea156e95733597e96278a27f52a43474bd5ca3276a09c11b596","plugin.json":"52ab812486e35074f32f4955f3e887ce571fe6cfe0dc554f920a4c9725488049"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "ucloud",
  name = "UCloud CDN",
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
        },
        fields = {
          {
            help_key = "meta.field.ucloud_project_id.help",
            key = "project_id",
            label = "",
            label_key = "meta.field.ucloud_project_id.label",
            required = true,
            type = "text",
          },
          {
            key = "public_key",
            label = "",
            label_key = "meta.field.ucloud_public_key.label",
            required = true,
            type = "text",
          },
          {
            key = "private_key",
            label = "",
            label_key = "meta.field.private_key.label",
            required = true,
            secret = true,
            type = "password",
          },
          {
            default = "cn-bj2",
            key = "region",
            label = "",
            label_key = "meta.field.region.label",
            type = "text",
          },
        },
        id = "ucloud_cdn",
        name = "UCloud CDN",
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

local function sign(params, privateKey)
  local keys = {}
  for key in pairs(params) do
    if string.lower(key) ~= "signature" then keys[#keys + 1] = key end
  end
  table.sort(keys)
  local data = {}
  for _, key in ipairs(keys) do data[#data + 1] = key .. tostring(params[key]) end
  data[#data + 1] = privateKey
  return lactssl.crypto.sha1(table.concat(data))
end

local function call(cfg, params, region)
  local publicKey = lactssl.cfg.string(cfg, "public_key", "")
  local privateKey = lactssl.cfg.string(cfg, "private_key", "")
  if publicKey == "" or privateKey == "" then return nil, "ucloud public_key and private_key are required" end
  if region and region ~= "" then params.Region = region end
  params.PublicKey = publicKey
  params.Signature = sign(params, privateKey)
  local response, err = lactssl.http.request({
    method = "POST",
    url = "https://api.ucloud.cn",
    body = lactssl.encoding.form_encode(params),
    content_type = "application/x-www-form-urlencoded",
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local result = lactssl.json.decode(response.body)
  if type(result) ~= "table" then return nil, "ucloud returned invalid JSON" end
  if not response.ok or result.RetCode ~= 0 then
    local message = result.Message
    if not message or message == "" then
      message = "HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
    end
    return nil, "ucloud error " .. tostring(result.RetCode) .. ": " .. tostring(message)
  end
  return result, nil
end

local function same_domain_set(left, right)
  local function normalize(value)
    local out = {}
    for item in string.gmatch(value or "", "[^,]+") do
      item = string.lower(lactssl.util.trim(item))
      if item ~= "" then out[item] = true end
    end
    return out
  end
  local a, b = normalize(left), normalize(right)
  local count = 0
  for key in pairs(a) do
    count = count + 1
    if not b[key] then return false end
  end
  for _ in pairs(b) do count = count - 1 end
  return count == 0
end

local function find_certificate(cfg, projectID, domain, allDomains)
  local params = { Action = "GetCertificateList", Mode = "trust", Domain = domain, Sort = "2" }
  if projectID ~= "" then params.ProjectId = projectID end
  local result, err = call(cfg, params, "")
  if err then return 0, err end
  for _, item in ipairs(result.CertificateList or {}) do
    if item.Domains and item.Domains ~= "" and same_domain_set(item.Domains, allDomains) then
      return tonumber(item.CertificateID) or 0, nil
    end
  end
  return 0, nil
end

local function upload_cert(cfg, projectID, name, cert)
  local crtBase64 = lactssl.encoding.base64_encode(cert.fullchain_pem or "")
  local keyBase64 = lactssl.encoding.base64_encode(cert.key_pem or "")
  local params = {
    Action = "UploadNormalCertificate",
    SslPublicKey = crtBase64,
    SslPrivateKey = keyBase64,
    CertificateName = name,
    SslMD5 = lactssl.crypto.md5(crtBase64 .. keyBase64),
  }
  if projectID ~= "" then params.ProjectId = projectID end
  local result, err = call(cfg, params, "")
  if err then
    if string.find(err, "重复上传证书", 1, true) then
      local domains = cert_domains(cert)
      local existing, findErr = find_certificate(cfg, projectID, domains[1] or "", table.concat(domains, ","))
      if not findErr and existing and existing > 0 then return existing, nil end
    end
    return nil, err
  end
  local id = tonumber(result.CertificateID)
  if not id or id <= 0 then return nil, "ucloud did not return a certificate id" end
  return id, nil
end

local function deploy_domain(cfg, projectID, region, domain, name, certID)
  local query = { Action = "GetUcdnDomainConfig", ["Domain.0"] = domain }
  if projectID ~= "" then query.ProjectId = projectID end
  local result, err = call(cfg, query, region)
  if err then return nil, err end
  local item = nil
  for _, candidate in ipairs(result.DomainList or {}) do
    if string.lower(candidate.Domain or "") == string.lower(domain) then
      item = candidate
      break
    end
  end
  if not item then return nil, "ucloud domain not found: " .. domain end
  local httpsCN = item.HttpsStatusCn or ""
  if item.HttpsStatusAbroad == "disable" and httpsCN == "disable" then httpsCN = "enable" end
  local update = {
    Action = "UpdateUcdnDomainHttpsConfigV2",
    DomainId = item.DomainId or "",
    CertName = name,
    CertId = tostring(certID),
    CertType = "ussl",
    EnableHttp2 = (item.EnableHttp2 and item.EnableHttp2 ~= "") and item.EnableHttp2 or "0",
    RedirectHttp2Https = (item.RedirectHttp2Https and item.RedirectHttp2Https ~= "") and item.RedirectHttp2Https or "1",
    TlsVersion = (item.TlsVersion and item.TlsVersion ~= "") and item.TlsVersion or "tlsv1.2,tlsv1.3",
  }
  if item.HttpsStatusAbroad == "enable" then update.HttpsStatusAbroad = "enable" end
  if httpsCN == "enable" then update.HttpsStatusCn = "enable" end
  if projectID ~= "" then update.ProjectId = projectID end
  local _, updateErr = call(cfg, update, region)
  return updateErr == nil and true or nil, updateErr
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local projectID = lactssl.cfg.string(cfg, "project_id", "")
  local publicKey = lactssl.cfg.string(cfg, "public_key", "")
  local privateKey = lactssl.cfg.string(cfg, "private_key", "")
  if publicKey == "" or privateKey == "" then return nil, "ucloud public_key and private_key are required" end
  local cert = ctx.certificate or {}
  local domains = lactssl.cfg.list(cfg, "domains")
  if #domains == 0 then domains = cert_domains(cert) end
  if #domains == 0 then return nil, "no ucloud domains selected" end
  local name = lactssl.cfg.string(cfg, "cert_name", "")
  if name == "" then
    local first = cert_domains(cert)[1] or "certificate"
    name = "lactssl-" .. string.gsub(first, "[^a-z0-9]+", "-") .. "-" .. lactssl.time.format(lactssl.time.now(), "20060102150405")
  end
  local certID, err = upload_cert(cfg, projectID, name, cert)
  if err then return nil, err end
  local region = lactssl.cfg.string(cfg, "region", "cn-bj2")
  if region == "" then region = "cn-bj2" end
  local errors = {}
  for _, domain in ipairs(domains) do
    local _, deployErr = deploy_domain(cfg, projectID, region, domain, name, certID)
    if deployErr then errors[#errors + 1] = domain .. ": " .. deployErr end
  end
  if #errors > 0 then return nil, "partial failed: " .. table.concat(errors, "; ") end
  return true
end

return plugin
