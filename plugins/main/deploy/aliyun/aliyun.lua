-- lactssl-plugin-files: {"i18n.json":"9f65c7219b137264e42e93d6f110c8862482a2a07df72632b9f75070ce8fb58d","icon.svg":"cb21fc53f968aa327c69a21965684e3d82f87a183683611d20743ff233e3930d","plugin.json":"4b758dafb4b0345e5208c34ce33407bcef40165042f19ab0a155dab14871c4e2"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "aliyun",
  name = "Aliyun",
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
              {
                label = "",
                label_key = "meta.field.deploy_target.option.esa",
                value = "esa",
              },
              {
                label = "",
                label_key = "meta.field.deploy_target.option.oss",
                value = "oss",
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
            help_key = "meta.field.aliyun_region.help",
            key = "region",
            label = "",
            label_key = "meta.field.aliyun_region.label",
            show_if = {
              key = "target",
              values = {
                "oss",
                "waf",
              },
            },
            type = "text",
          },
          {
            help_key = "meta.field.aliyun_domains.help",
            key = "domains",
            label = "",
            label_key = "meta.field.aliyun_domains.label",
            show_if = {
              key = "target",
              values = {
                "cdn",
                "dcdn",
                "oss",
                "waf",
              },
            },
            type = "text",
          },
          {
            help_key = "meta.field.cert_name.help",
            key = "cert_name",
            label = "",
            label_key = "meta.field.cert_name.label",
            show_if = {
              key = "target",
              values = {
                "cdn",
                "waf",
              },
            },
            type = "text",
          },
          {
            key = "bucket",
            label = "",
            label_key = "meta.field.bucket.label",
            required = true,
            show_if = {
              key = "target",
              value = "oss",
            },
            type = "text",
          },
          {
            help_key = "meta.field.site_id.help",
            key = "site_id",
            label = "",
            label_key = "meta.field.site_id.label",
            required = true,
            show_if = {
              key = "target",
              value = "esa",
            },
            type = "text",
          },
          {
            default = "tlsv1.2",
            key = "tls_version",
            label = "",
            label_key = "meta.field.tls_version.label",
            show_if = {
              key = "target",
              value = "waf",
            },
            type = "text",
          },
          {
            default = "true",
            key = "enable_tlsv3",
            label = "",
            label_key = "meta.field.enable_tlsv3.label",
            show_if = {
              key = "target",
              value = "waf",
            },
            type = "switch",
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
            key = "access_key_secret",
            label = "",
            label_key = "meta.field.access_key_secret.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "aliyun",
        name = "Aliyun",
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

local function aliyun_call(access_key, secret, endpoint, action, version, params)
  local function escape(value)
    return lactssl.encoding.rfc3986_encode(tostring(value), true)
  end
  local values = {
    AccessKeyId = access_key,
    Action = action,
    Format = "JSON",
    SignatureMethod = "HMAC-SHA1",
    SignatureNonce = lactssl.crypto.random_hex(16),
    SignatureVersion = "1.0",
    Timestamp = lactssl.time.format_utc(lactssl.time.now(), "2006-01-02T15:04:05Z"),
    Version = version,
  }
  for key, value in pairs(params or {}) do
    if value ~= nil and tostring(value) ~= "" then
      values[key] = tostring(value)
    end
  end
  local keys = {}
  for key in pairs(values) do keys[#keys + 1] = key end
  table.sort(keys)
  local parts = {}
  for _, key in ipairs(keys) do
    parts[#parts + 1] = escape(key) .. "=" .. escape(values[key])
  end
  local canonical = table.concat(parts, "&")
  local signature = lactssl.crypto.hmac_sha1_base64(secret .. "&", "GET&%2F&" .. escape(canonical))
  local url = string.gsub(endpoint, "/+$", "") .. "/?" .. canonical .. "&Signature=" .. escape(signature)
  local response, err = lactssl.http.request({
    method = "GET",
    url = url,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local body = tostring(response and response.body or "")
  local data, decode_err = lactssl.json.decode(body)
  if decode_err or type(data) ~= "table" then
    return nil, "invalid JSON response: " .. lactssl.util.truncate_utf8(body, 300)
  end
  if data.Code and data.Message then
    return nil, tostring(data.Code) .. ": " .. tostring(data.Message)
  end
  if not response.ok then
    return nil, "HTTP " .. tostring(response.status) .. ": " .. lactssl.util.truncate_utf8(body, 300)
  end
  return data
end

local function oss_authorization(access_key, secret, method, content_md5, content_type, date, resource)
  local string_to_sign = method .. "\n" .. content_md5 .. "\n" .. content_type .. "\n" .. date .. "\n" .. resource
  local signature = lactssl.crypto.hmac_sha1_base64(secret, string_to_sign)
  return "OSS " .. access_key .. ":" .. signature
end

local function call(cfg, endpoint, action, version, params)
  local access_key = lactssl.cfg.string(cfg, "access_key_id", "")
  local secret = lactssl.cfg.string(cfg, "access_key_secret", "")
  local data, err = aliyun_call(access_key, secret, endpoint, action, version, params)
  if err then return nil, err end
  return data, nil
end

local function cert_name(cfg, cert)
  local name = lactssl.cfg.string(cfg, "cert_name", "")
  if name ~= "" then return name end
  local first = cert_domains(cert)[1] or "certificate"
  return "lactssl-" .. string.gsub(first, "[^a-z0-9]+", "-") .. "-" .. lactssl.time.format(lactssl.time.now(), "20060102150405")
end

local function deploy_cdn(cfg, cert, domains)
  local name = cert_name(cfg, cert)
  local errors = {}
  for _, domain in ipairs(domains) do
    local _, err = call(cfg, "https://cdn.aliyuncs.com", "SetCdnDomainSSLCertificate", "2018-05-10", {
      DomainName = domain,
      SSLProtocol = "on",
      SSLPub = cert.fullchain_pem or "",
      SSLPri = cert.key_pem or "",
      CertType = "upload",
      CertName = name,
    })
    if err then errors[#errors + 1] = domain .. ": " .. err end
  end
  if #errors > 0 then return nil, "partial failed: " .. table.concat(errors, "; ") end
  return true
end

local function deploy_dcdn(cfg, cert, domains)
  local errors = {}
  for _, domain in ipairs(domains) do
    local _, err = call(cfg, "https://dcdn.aliyuncs.com", "SetDcdnDomainSSLCertificate", "2018-01-15", {
      DomainName = domain,
      SSLPub = cert.fullchain_pem or "",
      SSLPri = cert.key_pem or "",
      SSLProtocol = "on",
      CertType = "upload",
    })
    if err then errors[#errors + 1] = domain .. ": " .. err end
  end
  if #errors > 0 then return nil, "partial failed: " .. table.concat(errors, "; ") end
  return true
end

local function deploy_esa(cfg, cert)
  local siteID = lactssl.cfg.string(cfg, "site_id", "")
  if siteID == "" then return nil, "aliyun ESA site_id is required" end
  if not tonumber(siteID) then return nil, "aliyun ESA site_id is invalid: " .. siteID end
  local _, err = call(cfg, "https://esa.ap-southeast-1.aliyuncs.com", "SetCertificate", "2024-09-10", {
    SiteId = siteID,
    Type = "upload",
    Certificate = cert.fullchain_pem or "",
    PrivateKey = cert.key_pem or "",
  })
  if err then return nil, err end
  return true
end

local function deploy_oss(cfg, cert, domains)
  local accessKey = lactssl.cfg.string(cfg, "access_key_id", "")
  local secretKey = lactssl.cfg.string(cfg, "access_key_secret", "")
  local region = lactssl.cfg.string(cfg, "region", "")
  local bucket = lactssl.cfg.string(cfg, "bucket", "")
  if region == "" or bucket == "" then return nil, "aliyun OSS region and bucket are required" end
  local errors = {}
  for _, domain in ipairs(domains) do
    local xml = '<?xml version="1.0" encoding="UTF-8"?>' ..
      '<BucketCnameConfiguration><Cname><Domain>' .. domain .. '</Domain>' ..
      '<CertificateConfiguration><PrivateKey>' .. (cert.key_pem or "") .. '</PrivateKey>' ..
      '<Certificate>' .. (cert.fullchain_pem or "") .. '</Certificate>' ..
      '<Force>true</Force></CertificateConfiguration></Cname></BucketCnameConfiguration>'
    local contentMD5 = lactssl.crypto.md5_base64(xml)
    local date = lactssl.time.format_utc(lactssl.time.now(), "Mon, 02 Jan 2006 15:04:05 GMT")
    local resource = "/" .. bucket .. "/?cname&comp=add"
    local authorization = oss_authorization(
      accessKey, secretKey, "POST", contentMD5, "application/xml", date, resource
    )
    local response, err = lactssl.http.request({
      method = "POST",
      url = "https://" .. bucket .. "." .. region .. ".aliyuncs.com/?cname&comp=add",
      headers = {
        ["Date"] = date,
        ["Content-MD5"] = contentMD5,
        ["Authorization"] = authorization,
      },
      body = xml,
      content_type = "application/xml",
      timeout_ms = 30000,
    })
    if err then
      errors[#errors + 1] = domain .. ": " .. err
    elseif not response.ok then
      local code = string.match(response.body or "", "<Code>(.-)</Code>")
      local message = string.match(response.body or "", "<Message>(.-)</Message>")
      if code then
        errors[#errors + 1] = domain .. ": " .. code .. ": " .. tostring(message)
      else
        errors[#errors + 1] = domain .. ": HTTP " .. tostring(response.status) .. " " .. tostring(response.body)
      end
    end
  end
  if #errors > 0 then return nil, "partial failed: " .. table.concat(errors, "; ") end
  return true
end

local function deploy_waf(cfg, cert, domains)
  local region = lactssl.cfg.string(cfg, "region", "cn-hangzhou")
  if region == "" then region = "cn-hangzhou" end
  local name = cert_name(cfg, cert)
  local uploaded, err = call(cfg, "https://cas.aliyuncs.com", "UploadUserCertificate", "2020-04-07", {
    Cert = cert.fullchain_pem or "",
    Key = cert.key_pem or "",
    Name = name,
  })
  if err then return nil, err end
  local certID = type(uploaded) == "table" and tonumber(uploaded.CertId) or nil
  if not certID or certID <= 0 then return nil, "aliyun WAF did not return a certificate id" end
  local wafEndpoint = "https://wafopenapi." .. region .. ".aliyuncs.com"
  local instance, instanceErr = call(cfg, wafEndpoint, "DescribeInstance", "2021-10-01", { RegionId = region })
  if instanceErr then return nil, instanceErr end
  local instanceID = type(instance) == "table" and instance.InstanceId or nil
  if not instanceID or instanceID == "" then return nil, "aliyun WAF instance not found in " .. region end
  local certRef = tostring(certID) .. "-" .. region
  local tlsVersion = lactssl.cfg.string(cfg, "tls_version", "tlsv1.2")
  if tlsVersion == "" then tlsVersion = "tlsv1.2" end
  local enableTLSv3 = "true"
  local rawTLSv3 = lactssl.cfg.string(cfg, "enable_tlsv3", "")
  if rawTLSv3 ~= "" then enableTLSv3 = lactssl.cfg.bool(cfg, "enable_tlsv3") and "true" or "false" end
  local errors = {}
  for _, domain in ipairs(domains) do
    local detail, detailErr = call(cfg, wafEndpoint, "DescribeDomainDetail", "2021-10-01", {
      RegionId = region,
      InstanceId = instanceID,
      Domain = domain,
    })
    if detailErr then
      errors[#errors + 1] = domain .. ": " .. detailErr
    elseif type(detail) ~= "table" or type(detail.Listen) ~= "table" then
      errors[#errors + 1] = domain .. ": listen config missing"
    else
      detail.Listen.CertId = certRef
      if type(detail.Listen.HttpsPorts) ~= "table" or #detail.Listen.HttpsPorts == 0 then
        detail.Listen.HttpsPorts = { 443 }
      end
      local redirect = type(detail.Redirect) == "table" and detail.Redirect or {}
      if redirect.AllBackends ~= nil then redirect.Backends = redirect.AllBackends end
      local _, modifyErr = call(cfg, wafEndpoint, "ModifyDomain", "2021-10-01", {
        RegionId = region,
        InstanceId = instanceID,
        Domain = domain,
        Listen = lactssl.json.encode(detail.Listen),
        Redirect = lactssl.json.encode(redirect),
        TLSVersion = tlsVersion,
        EnableTLSv3 = enableTLSv3,
      })
      if modifyErr then errors[#errors + 1] = domain .. ": " .. modifyErr end
    end
  end
  if #errors > 0 then return nil, "partial failed: " .. table.concat(errors, "; ") end
  return true
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local accessKey = lactssl.cfg.string(cfg, "access_key_id", "")
  local secretKey = lactssl.cfg.string(cfg, "access_key_secret", "")
  if accessKey == "" or secretKey == "" then return nil, "aliyun access_key_id and access_key_secret are required" end
  local target = lactssl.cfg.string(cfg, "target", "cdn")
  if target == "" then target = "cdn" end
  local cert = ctx.certificate or {}
  local domains = lactssl.cfg.list(cfg, "domains")
  if #domains == 0 then domains = cert_domains(cert) end
  if target == "esa" then return deploy_esa(cfg, cert) end
  if #domains == 0 then return nil, "no aliyun domains selected" end
  if target == "cdn" then return deploy_cdn(cfg, cert, domains) end
  if target == "dcdn" then return deploy_dcdn(cfg, cert, domains) end
  if target == "oss" then return deploy_oss(cfg, cert, domains) end
  if target == "waf" then return deploy_waf(cfg, cert, domains) end
  return nil, "invalid aliyun target: " .. target
end

return plugin
