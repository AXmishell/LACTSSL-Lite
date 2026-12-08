-- lactssl-plugin-files: {"i18n.json":"9f829efa7310953d28d898d3b1d537aa90659898d059cdebf92684829c290e89","plugin.json":"4f250b37d6b15929e6c6dc31cf4af53f768c7b072d2b2977a2019466331da833"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "lecdn",
  name = "LeCDN",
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
            help_key = "meta.field.lecdn_domain.help",
            key = "domain",
            label = "",
            label_key = "meta.field.domain.label",
            type = "text",
          },
          {
            help_key = "meta.field.lecdn_site_id.help",
            key = "site_id",
            label = "",
            label_key = "meta.field.site_id.label",
            required = true,
            type = "text",
          },
        },
        fields = {
          {
            key = "url",
            label = "",
            label_key = "meta.field.lecdn_url.label",
            placeholder_key = "meta.field.lecdn_url.placeholder",
            required = true,
            type = "text",
          },
          {
            key = "username",
            label = "",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "password",
            label = "",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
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
        id = "lecdn",
        name = "LeCDN",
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

local function join_url(base, path)
  return lactssl.util.trim_right(base, "/") .. "/" .. string.gsub(path, "^/+", "")
end

local function request(cfg, token, method, path, query, payload)
  local headers = {}
  if token and token ~= "" then
    headers["Authorization"] = "Bearer " .. token
    headers["cookie"] = "LeCDN-Client=" .. token
  end
  local req = {
    method = method,
    url = join_url(lactssl.cfg.string(cfg, "url", ""), path),
    headers = headers,
    query = query,
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
  }
  if payload ~= nil then req.json = payload end
  local response, err = lactssl.http.request(req)
  if err then return nil, err end
  local result = lactssl.json.decode(response.body)
  if type(result) ~= "table" then
    return nil, "lecdn returned invalid JSON"
  end
  if not response.ok or result.code ~= 200 then
    local message = result.msg
    if not message or message == "" then
      message = "HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
    end
    return nil, "lecdn error: " .. tostring(message)
  end
  return result.data, nil
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local username = lactssl.cfg.string(cfg, "username", "")
  local password = lactssl.cfg.string(cfg, "password", "")
  if username == "" or password == "" then
    return nil, "lecdn username and password are required"
  end
  local siteID = tonumber(lactssl.cfg.string(cfg, "site_id", ""))
  if not siteID or siteID <= 0 then
    return nil, "lecdn site_id is required"
  end
  local cert = ctx.certificate or {}
  local domain = lactssl.cfg.string(cfg, "domain", "")
  if domain == "" then domain = cert.domain or "" end
  if domain == "" then return nil, "lecdn domain is required" end

  local loginData, err = request(cfg, "", "POST", "/prod-api/login", nil, {
    username = username,
    password = password,
  })
  if err then return nil, err end
  local token = type(loginData) == "table" and loginData.token or nil
  if not token or token == "" then
    return nil, "lecdn login failed: token missing"
  end

  local certName = "lactssl-" .. lactssl.crypto.sha256(cert.fullchain_pem or "")
  local certID = nil
  local listData = request(cfg, token, "GET", "/prod-api/certificate", {
    current_page = 1,
    total = 9999,
    page_size = 9999,
  }, nil)
  if type(listData) == "table" and type(listData.items) == "table" then
    for _, item in ipairs(listData.items) do
      if item.name == certName then
        certID = item.id
        break
      end
    end
  end
  if not certID then
    local uploaded, uploadErr = request(cfg, token, "POST", "/prod-api/certificate", nil, {
      ssl_key = lactssl.encoding.base64_encode(cert.key_pem or ""),
      ssl_pem = lactssl.encoding.base64_encode(cert.fullchain_pem or ""),
      type = "upload",
      auto_renewal = false,
      name = certName,
    })
    if uploadErr then return nil, uploadErr end
    certID = type(uploaded) == "table" and uploaded.id or nil
    if not certID or tonumber(certID) <= 0 then
      return nil, "lecdn did not return a certificate id"
    end
  end

  local domainData, domainErr = request(cfg, token, "GET", "/prod-api/site/" .. tostring(siteID) .. "/domain_name", nil, nil)
  if domainErr then return nil, domainErr end
  local domainID = nil
  if type(domainData) == "table" then
    for _, item in ipairs(domainData) do
      if item.domain_name == domain then
        domainID = item.id
        break
      end
    end
  end
  if not domainID then
    return nil, "lecdn domain not found: " .. domain
  end

  local _, deployErr = request(cfg, token, "PUT", "/prod-api/site/" .. tostring(siteID) .. "/domain_name/certificate", nil, {
    certificate_enable = true,
    certificate_id = certID,
    domain_name_id = domainID,
  })
  if deployErr then return nil, deployErr end
  return true
end

return plugin
