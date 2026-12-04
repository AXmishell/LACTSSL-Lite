local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "UPYUN",
  version = "1.0.0",
  deployers = {
    {
      id = "upyun_cdn",
      name = "UPYUN",
      fields = {
        { key = "username", label_key = "meta.field.username.label", type = "text", required = true },
        { key = "password", label_key = "meta.field.password.label", type = "password", secret = true, required = true },
      },
      deploy_fields = {
        { key = "domains", label_key = "meta.field.domains.label", type = "text", help_key = "meta.field.domains.help" },
        {
          key = "force_https",
          label_key = "meta.field.upyun_force_https.label",
          type = "select",
          default = "keep",
          options = {
            { value = "keep", label_key = "meta.field.tristate.option.keep" },
            { value = "true", label_key = "meta.field.tristate.option.true" },
            { value = "false", label_key = "meta.field.tristate.option.false" },
          },
        },
        {
          key = "https",
          label_key = "meta.field.upyun_https.label",
          type = "select",
          default = "keep",
          options = {
            { value = "keep", label_key = "meta.field.tristate.option.keep" },
            { value = "true", label_key = "meta.field.tristate.option.true" },
            { value = "false", label_key = "meta.field.tristate.option.false" },
          },
        },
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

local function request(cfg, path, payload, cookie)
  local headers = { ["User-Agent"] = "LACTSSL-Lite-Lua-Plugin/1" }
  if cookie and cookie ~= "" then headers["Cookie"] = cookie end
  local response, err = lactssl.http.request({
    method = "POST",
    url = "https://console.upyun.com" .. path,
    headers = headers,
    json = payload,
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
  })
  if err then return nil, nil, err end
  local result = lactssl.json.decode(response.body)
  if type(result) == "table" and type(result.data) == "table" and result.data.error_code and result.data.error_code ~= 0 then
    return nil, nil, "upyun error " .. tostring(result.data.error_code) .. ": " .. tostring(result.data.message)
  end
  if not response.ok then
    return nil, nil, "upyun returned HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
  end
  return result, response, nil
end

local function parse_tristate(value)
  value = string.lower(lactssl.util.trim(value or "keep"))
  if value == "true" or value == "1" or value == "on" or value == "enable" then return true end
  if value == "false" or value == "0" or value == "off" or value == "disable" then return false end
  return nil
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local username = lactssl.cfg.string(cfg, "username", "")
  local password = lactssl.cfg.string(cfg, "password", "")
  if username == "" or password == "" then return nil, "upyun username and password are required" end
  local cert = ctx.certificate or {}
  local domains = lactssl.cfg.list(cfg, "domains")
  if #domains == 0 then
    domains = {}
    if cert.domain and cert.domain ~= "" then domains[#domains + 1] = cert.domain end
    for _, value in ipairs(cert.domains or {}) do domains[#domains + 1] = value end
  end
  if #domains == 0 then return nil, "no upyun domains selected" end

  local _, loginResponse, loginErr = request(cfg, "/accounts/signin/", {
    username = username,
    password = password,
  }, nil)
  if loginErr then return nil, loginErr end
  local cookie = loginResponse.headers["set-cookie"] or ""
  if cookie == "" then return nil, "upyun login failed: cookie missing" end

  local upload, _, uploadErr = request(cfg, "/api/https/certificate/", {
    certificate = cert.fullchain_pem or "",
    private_key = cert.key_pem or "",
  }, cookie)
  if uploadErr then return nil, uploadErr end
  local certID = type(upload) == "table" and type(upload.data) == "table" and type(upload.data.result) == "table"
    and tonumber(upload.data.result.certificate_id) or nil
  if not certID or certID <= 0 then return nil, "upyun did not return a certificate id" end

  local forceHTTPS = parse_tristate(lactssl.cfg.string(cfg, "force_https", "keep"))
  local https = parse_tristate(lactssl.cfg.string(cfg, "https", "keep"))
  local errors = {}
  for _, domain in ipairs(domains) do
    local _, _, migrateErr = request(cfg, "/api/https/migrate/domain", {
      crt_id = certID,
      domain_name = domain,
    }, cookie)
    if migrateErr then
      errors[#errors + 1] = domain .. ": " .. migrateErr
    else
      local payload = { certificate_id = certID, domain = domain }
      if forceHTTPS ~= nil then payload.force_https = forceHTTPS end
      if https ~= nil then payload.https = https end
      local _, _, managerErr = request(cfg, "/api/https/certificate/manager", payload, cookie)
      if managerErr then errors[#errors + 1] = domain .. ": " .. managerErr end
    end
  end
  if #errors > 0 then return nil, "partial failed: " .. table.concat(errors, "; ") end
  return true
end

return plugin
