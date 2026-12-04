local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "Qiniu Cloud",
  version = "1.0.0",
  deployers = {
    {
      id = "qiniu",
      name = "Qiniu Cloud",
      fields = {
        { key = "access_key", label_key = "meta.field.access_key.label", type = "text", required = true },
        { key = "secret_key", label_key = "meta.field.secret_key.label", type = "password", secret = true, required = true },
      },
      deploy_fields = {
        {
          key = "domain_type",
          label_key = "meta.field.qiniu_domain_type.label",
          type = "select",
          default = "cdn",
          help_key = "meta.field.qiniu_domain_type.help",
          options = {
            { value = "cdn", label_key = "meta.field.qiniu_domain_type.option.cdn" },
            { value = "kodo", label_key = "meta.field.qiniu_domain_type.option.kodo" },
          },
        },
        { key = "domains", label_key = "meta.field.qiniu_domains.label", type = "text", help_key = "meta.field.qiniu_domains.help" },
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
