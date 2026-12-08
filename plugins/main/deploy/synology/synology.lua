-- lactssl-plugin-files: {"i18n.json":"a4b9b6cee870b0a7656838c74b0939f367e6ce832ab01bc0c62a58d3c453e9a0","plugin.json":"84d863c021a0b92759fa4b668a9b433b498f93ef777a95bbef7225af4658b4f7"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "synology",
  name = "Synology DSM",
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
            help_key = "meta.field.synology_certificate.help",
            key = "certificate",
            label = "",
            label_key = "meta.field.synology_certificate.label",
            type = "text",
          },
          {
            default = "false",
            help_key = "meta.field.synology_create.help",
            key = "create",
            label = "",
            label_key = "meta.field.synology_create.label",
            type = "switch",
          },
        },
        fields = {
          {
            help_key = "meta.field.synology_url.help",
            key = "panel_url",
            label = "",
            label_key = "meta.field.panel_url.label",
            placeholder_key = "meta.field.synology_url.placeholder",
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
            help_key = "meta.field.synology_otp_secret.help",
            key = "otp_secret",
            label = "",
            label_key = "meta.field.synology_otp_secret.label",
            secret = true,
            type = "password",
          },
          {
            help_key = "meta.field.synology_device_id.help",
            key = "device_id",
            label = "",
            label_key = "meta.field.synology_device_id.label",
            secret = true,
            type = "password",
          },
          {
            help_key = "meta.field.synology_device_name.help",
            key = "device_name",
            label = "",
            label_key = "meta.field.synology_device_name.label",
            type = "text",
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
        id = "synology",
        name = "Synology DSM",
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

local function base_url(cfg)
  return lactssl.util.trim_right(lactssl.cfg.string(cfg, "panel_url", ""), "/")
end

local function join_url(base, path)
  return base .. "/" .. string.gsub(path, "^/+", "")
end

local function get_json(cfg, path, query)
  local response, err = lactssl.http.request({
    method = "GET",
    url = join_url(base_url(cfg), path),
    query = query,
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "synology returned HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
  end
  return lactssl.json.decode(response.body), nil
end

local function post_form(cfg, path, form)
  local response, err = lactssl.http.request({
    method = "POST",
    url = join_url(base_url(cfg), path),
    form = form,
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "synology returned HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
  end
  return lactssl.json.decode(response.body), nil
end

local function discover_auth(cfg)
  local result, err = get_json(cfg, "/webapi/query.cgi", {
    api = "SYNO.API.Info",
    version = "1",
    method = "query",
    query = "SYNO.API.Auth",
  })
  if err or type(result) ~= "table" or type(result.data) ~= "table" then
    return "auth.cgi", 6
  end
  local entry = result.data["SYNO.API.Auth"]
  if type(entry) ~= "table" or not entry.path or entry.path == "" then
    return "auth.cgi", 6
  end
  local version = tonumber(entry.maxVersion) or 6
  return entry.path, version
end

local function login(cfg)
  local base = base_url(cfg)
  local username = lactssl.cfg.string(cfg, "username", "")
  local password = lactssl.cfg.string(cfg, "password", "")
  if base == "" then return nil, "panel_url is required" end
  if username == "" or password == "" then return nil, "username and password are required" end
  local authPath, authVersion = discover_auth(cfg)
  local form = {
    api = "SYNO.API.Auth",
    version = tostring(authVersion),
    method = "login",
    format = "sid",
    account = username,
    passwd = password,
    enable_syno_token = "yes",
  }
  local deviceID = lactssl.cfg.string(cfg, "device_id", "")
  local otpSecret = lactssl.cfg.string(cfg, "otp_secret", "")
  local deviceName = lactssl.cfg.string(cfg, "device_name", "LACTSSL-Lite")
  if deviceID ~= "" then
    form.device_name = deviceName
    form.device_id = deviceID
  elseif otpSecret ~= "" then
    local code, otpErr = lactssl.otp.totp(otpSecret, 6, 30)
    if otpErr then return nil, otpErr end
    form.enable_device_token = "yes"
    form.device_name = deviceName
    form.otp_code = code
  end
  local result, err = post_form(cfg, "/webapi/" .. authPath, form)
  if err then return nil, err end
  if type(result) ~= "table" or not result.success then
    local code = 0
    if type(result) == "table" and type(result.error) == "table" then code = tonumber(result.error.code) or 0 end
    if code == 403 and otpSecret == "" and deviceID == "" then
      return nil, "synology requires OTP but otp_secret is empty"
    end
    return nil, "synology login failed: code " .. tostring(code)
  end
  local data = result.data or {}
  if not data.sid or data.sid == "" then return nil, "synology login failed: sid missing" end
  return { sid = data.sid, token = data.synotoken or "", authPath = authPath, authVersion = authVersion }, nil
end

local function logout(cfg, session)
  if not session.sid then return end
  post_form(cfg, "/webapi/" .. session.authPath, {
    api = "SYNO.API.Auth",
    version = tostring(session.authVersion),
    method = "logout",
    _sid = session.sid,
  })
end

local function list_certificates(cfg, session)
  local result, err = post_form(cfg, "/webapi/entry.cgi", {
    api = "SYNO.Core.Certificate.CRT",
    method = "list",
    version = "1",
    _sid = session.sid,
  })
  if err then return nil, err end
  if type(result) ~= "table" or not result.success then
    local code = 0
    if type(result) == "table" and type(result.error) == "table" then code = tonumber(result.error.code) or 0 end
    return nil, "synology certificate list failed: code " .. tostring(code)
  end
  return (result.data and result.data.certificates) or {}, nil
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

local function wildcard_match(pattern, host)
  if string.sub(pattern, 1, 2) ~= "*." then return false end
  local suffix = string.sub(pattern, 2)
  if string.sub(host, -#suffix) ~= suffix then return false end
  local label = string.sub(host, 1, #host - #suffix)
  return label ~= "" and not string.find(label, ".", 1, true)
end

local function domain_match(left, right)
  left = string.lower(lactssl.util.trim(left or ""))
  right = string.lower(lactssl.util.trim(right or ""))
  if left == "" or right == "" then return false end
  if left == right then return true end
  return wildcard_match(left, right) or wildcard_match(right, left)
end

local function matches_any(left, right)
  for _, a in ipairs(left) do
    for _, b in ipairs(right) do
      if domain_match(a, b) then return true end
    end
  end
  return false
end

local function resolve_certificates(list, description, create, cert)
  if description ~= "" then
    for _, item in ipairs(list) do
      if item.desc == description or (item.subject and item.subject.common_name == description) or item.id == description then
        return { item }
      end
    end
    if create then return { { desc = description } } end
    return {}
  end
  local domains = cert_domains(cert)
  local out = {}
  for _, item in ipairs(list) do
    local candidates = {}
    if item.subject and item.subject.common_name then candidates[#candidates + 1] = item.subject.common_name end
    for _, domain in ipairs(item.domains or {}) do candidates[#candidates + 1] = domain end
    if matches_any(domains, candidates) then out[#out + 1] = item end
  end
  return out
end

local function import_certificate(cfg, session, cert, item)
  local asDefault = item.is_default == true
  local headers = {}
  if session.token and session.token ~= "" then headers["X-SYNO-TOKEN"] = session.token end
  local response, err = lactssl.http.multipart({
    method = "POST",
    url = join_url(base_url(cfg), "/webapi/entry.cgi"),
    headers = headers,
    fields = {
      api = "SYNO.Core.Certificate",
      method = "import",
      version = "1",
      _sid = session.sid,
      SynoToken = session.token,
      id = item.id or "",
      desc = item.desc or "",
      as_default = asDefault and "true" or "",
    },
    files = {
      { field = "key", filename = "key.pem", content = cert.key_pem or "", content_type = "application/octet-stream" },
      { field = "cert", filename = "cert.pem", content = cert.fullchain_pem or "", content_type = "application/octet-stream" },
      { field = "inter_cert", filename = "inter_cert.pem", content = lactssl.util.chain_pem(cert.fullchain_pem or ""), content_type = "application/octet-stream" },
    },
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "synology import returned HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
  end
  local result = lactssl.json.decode(response.body)
  if type(result) ~= "table" or not result.success then
    local code = 0
    if type(result) == "table" and type(result.error) == "table" then code = tonumber(result.error.code) or 0 end
    return nil, "synology import failed: code " .. tostring(code)
  end
  return true
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local session, err = login(cfg)
  if err then return nil, err end
  local list, listErr = list_certificates(cfg, session)
  if listErr then
    logout(cfg, session)
    return nil, listErr
  end
  local description = lactssl.cfg.string(cfg, "certificate", "")
  local create = lactssl.cfg.bool(cfg, "create")
  local targets = resolve_certificates(list, description, create, ctx.certificate or {})
  if #targets == 0 then
    logout(cfg, session)
    if description ~= "" then return nil, "synology certificate not found: " .. description end
    return nil, "no synology certificates matched"
  end
  local errors = {}
  for _, item in ipairs(targets) do
    local _, importErr = import_certificate(cfg, session, ctx.certificate or {}, item)
    if importErr then
      local label = item.desc or item.id or "certificate"
      errors[#errors + 1] = tostring(label) .. ": " .. importErr
    end
  end
  logout(cfg, session)
  if #errors > 0 then return nil, "partial failed: " .. table.concat(errors, "; ") end
  return true
end

return plugin
