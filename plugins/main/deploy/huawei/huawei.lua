-- lactssl-plugin-files: {"i18n.json":"a9dd6947351654f5068f8be686afa7c8b09af31fcbf7b5a2814bdad9ad3e7924","plugin.json":"93e07c52e3851b41bd0f0e4a4d0426d15f3bf1ce776f28505f1650dfda36d98a"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "huawei",
  name = "Huawei Cloud CDN",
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
          {
            help_key = "meta.field.enterprise_project_id.help",
            key = "enterprise_project_id",
            label = "",
            label_key = "meta.field.enterprise_project_id.label",
            type = "text",
          },
        },
        id = "huawei_cdn",
        name = "Huawei Cloud CDN",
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

local function sign(accessKey, secretKey, method, path, query, body, contentType, date)
  local canonicalURI = lactssl.encoding.rfc3986_encode(path, false)
  if string.sub(canonicalURI, -1) ~= "/" then canonicalURI = canonicalURI .. "/" end
  local canonicalHeaders = "content-type:" .. lactssl.util.trim(contentType) .. "\n" ..
    "host:cdn.myhuaweicloud.com\n" ..
    "x-sdk-date:" .. date .. "\n"
  local signedHeaders = "content-type;host;x-sdk-date"
  local canonical = table.concat({
    method,
    canonicalURI,
    query or "",
    canonicalHeaders,
    signedHeaders,
    lactssl.crypto.sha256(body),
  }, "\n")
  local stringToSign = "SDK-HMAC-SHA256\n" .. date .. "\n" .. lactssl.crypto.sha256(canonical)
  local signature = lactssl.crypto.hmac_sha256(secretKey, stringToSign)
  return "SDK-HMAC-SHA256 Access=" .. accessKey .. ", SignedHeaders=" .. signedHeaders .. ", Signature=" .. signature
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local accessKey = lactssl.cfg.string(cfg, "access_key_id", "")
  local secretKey = lactssl.cfg.string(cfg, "secret_access_key", "")
  if accessKey == "" or secretKey == "" then
    return nil, "huawei access_key_id and secret_access_key are required"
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
  local projectID = lactssl.cfg.string(cfg, "enterprise_project_id", "")
  local contentType = "application/json"

  local errors = {}
  for _, domain in ipairs(domains) do
    local payload = {
      configs = {
        https = {
          https_status = "on",
          certificate_type = "server",
          certificate_source = 0,
          certificate_name = name,
          certificate_value = cert.fullchain_pem or "",
          private_key = cert.key_pem or "",
        },
      },
    }
    local body = lactssl.json.encode(payload)
    local path = "/v1.0/cdn/domains/" .. domain .. "/configs"
    local query = ""
    if projectID ~= "" then
      query = "enterprise_project_id=" .. lactssl.encoding.rfc3986_encode(projectID, true)
    end
    local date = lactssl.time.format_utc(lactssl.time.now(), "20060102T150405Z")
    local authorization = sign(accessKey, secretKey, "PUT", path, query, body, contentType, date)
    local url = "https://cdn.myhuaweicloud.com/v1.0/cdn/domains/" ..
      lactssl.encoding.url_path_escape(domain) .. "/configs"
    if query ~= "" then url = url .. "?" .. query end
    local response, err = lactssl.http.request({
      method = "PUT",
      url = url,
      headers = {
        ["Content-Type"] = contentType,
        ["X-Sdk-Date"] = date,
        ["Authorization"] = authorization,
      },
      body = body,
      content_type = contentType,
      timeout_ms = 30000,
    })
    if err then
      errors[#errors + 1] = domain .. ": " .. err
    elseif not response.ok then
      errors[#errors + 1] = domain .. ": HTTP " .. tostring(response.status) .. " " .. tostring(response.body)
    end
  end
  if #errors > 0 then return nil, "partial failed: " .. table.concat(errors, "; ") end
  return true
end

return plugin
