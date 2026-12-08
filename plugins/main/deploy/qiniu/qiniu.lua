-- lactssl-plugin-files: {"i18n.json":"880ea275c5eb09e6a16918264ea0baf5949ad1d59d48867d6581a456a51322a4","icon.svg":"a4fe26467b704e1e40f8505f6418d039ff9d06f706c08b6c8ecdf7758351a9f2","plugin.json":"a9a8623e4c6265a1cad6f568626da1bff703b259f08ad352d4d745b7982db31a"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "qiniu",
  name = "Qiniu Cloud",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "deployer", version = "1", methods = { "deploy" } },
    { name = "verify.read", version = "1", methods = { "verify" } },
    { name = "planner", version = "1", methods = { "plan" } },
    { name = "options", version = "1", methods = { "options" } },
  },
  permissions = { "network:http", "network:https", "network:private" },
  metadata = {
    deployers = {
      {
        object_rules = {
          { field = "domains", multiple = true, fallback = true, kind = "domain" },
        },
        deploy_fields = {
          {
            default = "cdn",
            help_key = "meta.field.qiniu_domain_type.help",
            key = "domain_type",
            label = "",
            label_key = "meta.field.qiniu_domain_type.label",
            options = {
              {
                label = "",
                label_key = "meta.field.qiniu_domain_type.option.cdn",
                value = "cdn",
              },
              {
                label = "",
                label_key = "meta.field.qiniu_domain_type.option.kodo",
                value = "kodo",
              },
            },
            type = "select",
          },
          {
            help_key = "meta.field.qiniu_domains.help",
            key = "domains",
            label = "",
            label_key = "meta.field.qiniu_domains.label",
            multiple = true,
            options_source = "qiniu_domains",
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
        id = "qiniu",
        name = "Qiniu Cloud",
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

local function auth_token(accessKey, secretKey, data)
  return accessKey .. ":" .. lactssl.crypto.hmac_sha1_base64url(secretKey, data)
end

local function qbox_token(accessKey, secretKey, pathAndQuery)
  return auth_token(accessKey, secretKey, pathAndQuery .. "\n")
end

local function request_token(accessKey, secretKey, method, pathAndQuery, host, contentType, date, body)
  local data = method .. " " .. pathAndQuery .. "\nHost: " .. host
  if contentType ~= "" then data = data .. "\nContent-Type: " .. contentType end
  if date ~= "" then data = data .. "\nX-Qiniu-Date: " .. date end
  data = data .. "\n\n" .. body
  return auth_token(accessKey, secretKey, data)
end

local function parse_result(body)
  local result = lactssl.json.decode(body)
  if type(result) ~= "table" then return { code = 0, error = "", certID = "" } end
  if result.code == nil then result.code = 0 end
  return result
end

local function qiniu_error(status, body, result)
  if result.error and result.error ~= "" then
    return "qiniu error " .. tostring(result.code) .. ": " .. tostring(result.error)
  end
  return "qiniu returned HTTP " .. tostring(status) .. ": " .. tostring(body)
end

local function ok_response(response, result)
  return response.ok and (result.code == 0 or result.code == 200)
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

local function upload_cert(cfg, cert, name, commonName)
  local accessKey = lactssl.cfg.string(cfg, "access_key", "")
  local secretKey = lactssl.cfg.string(cfg, "secret_key", "")
  local path = "/sslcert"
  local payload = lactssl.json.encode({
    name = name,
    common_name = commonName,
    ca = cert.fullchain_pem or "",
    pri = cert.key_pem or "",
  })
  local response, err = lactssl.http.request({
    method = "POST",
    url = "https://fusion.qiniuapi.com" .. path,
    headers = {
      ["Authorization"] = "QBox " .. qbox_token(accessKey, secretKey, path),
    },
    body = payload,
    content_type = "application/json",
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local result = parse_result(response.body)
  if not ok_response(response, result) then return nil, qiniu_error(response.status, response.body, result) end
  if not result.certID or result.certID == "" then return nil, "qiniu did not return a certificate id" end
  return result.certID, nil
end

local function domain_request(cfg, method, path, payload)
  local accessKey = lactssl.cfg.string(cfg, "access_key", "")
  local secretKey = lactssl.cfg.string(cfg, "secret_key", "")
  local host = "api.qiniu.com"
  local date = lactssl.time.format_utc(lactssl.time.now(), "20060102T150405Z")
  local token = request_token(accessKey, secretKey, method, path, host, "application/json", date, payload)
  local response, err = lactssl.http.request({
    method = method,
    url = "https://" .. host .. path,
    headers = {
      ["Authorization"] = "Qiniu " .. token,
      ["X-Qiniu-Date"] = date,
    },
    body = payload,
    content_type = "application/json",
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local result = parse_result(response.body)
  return { status = response.status, body = response.body, result = result }, nil
end

local function bind_cdn(cfg, domain, certID)
  local basePath = "/domain/" .. lactssl.encoding.url_path_escape(domain)
  local first, err = domain_request(cfg, "PUT", basePath .. "/httpsconf", lactssl.json.encode({ certId = certID }))
  if err then return nil, err end
  if ok_response({ ok = first.status >= 200 and first.status < 300 }, first.result) then return true end
  if first.status >= 500 or first.status == 401 or first.status == 403 then
    return nil, qiniu_error(first.status, first.body, first.result)
  end
  local second, secondErr = domain_request(cfg, "PUT", basePath .. "/sslize", lactssl.json.encode({
    certId = certID,
    forceHttps = false,
    http2Enable = true,
  }))
  if secondErr then return nil, secondErr end
  if ok_response({ ok = second.status >= 200 and second.status < 300 }, second.result) then return true end
  return nil, qiniu_error(second.status, second.body, second.result)
end

local function bind_kodo(cfg, domain, certID)
  local accessKey = lactssl.cfg.string(cfg, "access_key", "")
  local secretKey = lactssl.cfg.string(cfg, "secret_key", "")
  local path = "/cert/bind"
  local payload = lactssl.json.encode({ certid = certID, domain = domain })
  local response, err = lactssl.http.request({
    method = "POST",
    url = "https://api.qiniu.com" .. path,
    headers = {
      ["Authorization"] = "QBox " .. qbox_token(accessKey, secretKey, path),
    },
    body = payload,
    content_type = "application/json",
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local result = parse_result(response.body)
  if response.status < 200 or response.status >= 300 or (result.error and result.error ~= "") or (result.code ~= 0 and result.code ~= 200) then
    return nil, qiniu_error(response.status, response.body, result)
  end
  return true
end

-- plan 用于在证书申请时读取目标域名。CDN 与 Kodo 使用不同的只读接口：
-- CDN 走 api.qiniu.com/domain，Kodo 先列 Bucket 再逐个读取自定义源站域名。
local plan_domain_limit = 5000
local plan_bucket_limit = 50

local function signed_get(host, accessKey, secretKey, path)
  local date = lactssl.time.format_utc(lactssl.time.now(), "20060102T150405Z")
  local token = request_token(accessKey, secretKey, "GET", path, host, "", date, "")
  local response, err = lactssl.http.request({
    method = "GET",
    url = "https://" .. host .. path,
    headers = {
      ["Authorization"] = "Qiniu " .. token,
      ["X-Qiniu-Date"] = date,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local result = parse_result(response.body)
  if not ok_response(response, result) then return nil, qiniu_error(response.status, response.body, result) end
  return result, nil
end

local function append_plan_domain(domains, seen, value)
  local domain = string.lower(lactssl.util.trim(tostring(value or "")))
  if domain == "" or seen[domain] then return false end
  seen[domain] = true
  domains[#domains + 1] = domain
  return #domains >= plan_domain_limit
end

local function list_cdn_domains(cfg)
  local accessKey = lactssl.cfg.string(cfg, "access_key", "")
  local secretKey = lactssl.cfg.string(cfg, "secret_key", "")
  local domains, seen = {}, {}
  local marker = ""
  for _ = 1, 10 do
    local path = "/domain?limit=1000"
    if marker ~= "" then path = path .. "&marker=" .. lactssl.encoding.url_encode(marker) end
    local result, err = signed_get("api.qiniu.com", accessKey, secretKey, path)
    if err then return nil, err end
    local rows = result.domains
    if type(rows) ~= "table" then rows = {} end
    for _, row in ipairs(rows) do
      local value = row
      if type(row) == "table" then value = row.name or row.domain end
      if append_plan_domain(domains, seen, value) then return domains, nil end
    end
    local nextMarker = lactssl.util.trim(tostring(result.marker or ""))
    if nextMarker == "" or nextMarker == marker then break end
    marker = nextMarker
  end
  return domains, nil
end

local function list_kodo_domains(cfg)
  local accessKey = lactssl.cfg.string(cfg, "access_key", "")
  local secretKey = lactssl.cfg.string(cfg, "secret_key", "")
  local buckets, err = signed_get("uc.qiniuapi.com", accessKey, secretKey, "/buckets")
  if err then return nil, err end
  local domains, seen = {}, {}
  local bucketCount, firstErr = 0, nil
  for _, bucket in ipairs(buckets) do
    if bucketCount >= plan_bucket_limit then break end
    local bucketName = lactssl.util.trim(tostring(bucket or ""))
    if type(bucket) == "string" and bucketName ~= "" then
      bucketCount = bucketCount + 1
      local path = "/domain?bucket=" .. lactssl.encoding.url_encode(bucketName)
      local result, bucketErr = signed_get("uc.qiniuapi.com", accessKey, secretKey, path)
      if bucketErr then
        -- 单个空间读取失败不阻断其他空间；全部失败时再返回首个错误。
        if not firstErr then firstErr = "bucket " .. bucketName .. ": " .. bucketErr end
      else
        for _, row in ipairs(result) do
          local value = row
          if type(row) == "table" then value = row.domain or row.name end
          if append_plan_domain(domains, seen, value) then return domains, nil end
        end
      end
    end
  end
  if #domains == 0 and firstErr then return nil, firstErr end
  return domains, nil
end

local function discover_domains(cfg)
  if lactssl.cfg.string(cfg, "access_key", "") == "" or lactssl.cfg.string(cfg, "secret_key", "") == "" then
    return nil, "qiniu access_key and secret_key are required"
  end
  local domainType = lactssl.cfg.string(cfg, "domain_type", "cdn")
  if domainType == "" then domainType = "cdn" end
  if domainType == "cdn" then
    return list_cdn_domains(cfg)
  end
  if domainType == "kodo" then
    return list_kodo_domains(cfg)
  end
  return nil, "invalid qiniu domain_type: " .. domainType
end

function plugin.plan(ctx)
  local domains, err = discover_domains(merge(ctx.auth, ctx.config))
  if err then return nil, err end
  local objects = {}
  for _, domain in ipairs(domains) do
    objects[#objects + 1] = { value = domain, name = domain, domains = { domain } }
  end
  return { ok = true, field = "domains", multiple = true, objects = objects }
end

function plugin.options(ctx)
  local domains, err = discover_domains(merge(ctx.auth, ctx.config))
  if err then return nil, err end
  local query = string.lower(lactssl.util.trim(tostring(ctx.query or "")))
  local options = {}
  for _, domain in ipairs(domains) do
    if query == "" or string.find(domain, query, 1, true) then
      options[#options + 1] = { label = domain, value = domain }
    end
  end
  return options, nil
end

-- 只读探测证书管理接口，确认 AccessKey / SecretKey 有效且具备上传证书的权限。
-- 证书上传是 CDN 与 Kodo 两种部署方式共同的第一步，因此凭据级验证统一走这里。
local function verify_cert_access(cfg)
  local accessKey = lactssl.cfg.string(cfg, "access_key", "")
  local secretKey = lactssl.cfg.string(cfg, "secret_key", "")
  local path = "/sslcert?limit=1"
  local response, err = lactssl.http.request({
    method = "GET",
    url = "https://fusion.qiniuapi.com" .. path,
    headers = {
      ["Authorization"] = "QBox " .. qbox_token(accessKey, secretKey, path),
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local result = parse_result(response.body)
  if not ok_response(response, result) then return nil, qiniu_error(response.status, response.body, result) end
  return true, nil
end

function plugin.verify(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  if lactssl.cfg.string(cfg, "access_key", "") == "" then
    return {
      ok = false,
      checks = { { key = "config", status = "failed", message = "access_key is required" } },
    }
  end
  if lactssl.cfg.string(cfg, "secret_key", "") == "" then
    return {
      ok = false,
      checks = { { key = "config", status = "failed", message = "secret_key is required" } },
    }
  end
  local domainType = lactssl.cfg.string(cfg, "domain_type", "")
  if domainType ~= "" and domainType ~= "cdn" and domainType ~= "kodo" then
    return {
      ok = false,
      checks = { { key = "config", status = "failed", message = "invalid domain_type: " .. domainType } },
    }
  end
  local _, err = verify_cert_access(cfg)
  if err then
    return {
      ok = false,
      checks = { { key = "auth", status = "failed", message = err } },
    }
  end
  return { ok = true, checks = { { key = "auth", status = "ok" } } }
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local accessKey = lactssl.cfg.string(cfg, "access_key", "")
  local secretKey = lactssl.cfg.string(cfg, "secret_key", "")
  if accessKey == "" or secretKey == "" then return nil, "qiniu access_key and secret_key are required" end
  local cert = ctx.certificate or {}
  local domainType = lactssl.cfg.string(cfg, "domain_type", "cdn")
  if domainType == "" then domainType = "cdn" end
  local domains = lactssl.cfg.list(cfg, "domains")
  if #domains == 0 then domains = cert_domains(cert) end
  if #domains == 0 then return nil, "no qiniu domains selected" end
  local certName = lactssl.cfg.string(cfg, "cert_name", "")
  if certName == "" then
    certName = (cert.domain or "certificate") .. "-" .. lactssl.time.format(lactssl.time.now(), "20060102150405")
  end
  local commonName = cert.domain or domains[1]
  local certID, err = upload_cert(cfg, cert, certName, commonName)
  if err then return nil, err end
  local errors = {}
  for _, domain in ipairs(domains) do
    local bindErr
    if domainType == "kodo" then
      _, bindErr = bind_kodo(cfg, domain, certID)
    elseif domainType == "cdn" then
      _, bindErr = bind_cdn(cfg, domain, certID)
    else
      return nil, "invalid qiniu domain_type: " .. domainType
    end
    if bindErr then errors[#errors + 1] = domain .. ": " .. bindErr end
  end
  if #errors > 0 then return nil, "partial failed: " .. table.concat(errors, "; ") end
  return true
end

return plugin
