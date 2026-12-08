-- lactssl-plugin-files: {"i18n.json":"c55dc7b91d62c6c24ab1801f76a0c6ce6e00599643d156f02e4c225e55629fbe","plugin.json":"8dae78ace1f203a96ec345451533de7350c4782dab20ebf05db3c4edf0cd5001"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "nginx_proxy_manager",
  name = "Nginx Proxy Manager",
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
            help_key = "meta.field.npm_proxy_hosts.help",
            key = "proxy_hosts",
            label = "",
            label_key = "meta.field.npm_proxy_hosts.label",
            type = "text",
          },
          {
            help_key = "meta.field.npm_cert_label.help",
            key = "certificate_label",
            label = "",
            label_key = "meta.field.npm_cert_label.label",
            type = "text",
          },
        },
        fields = {
          {
            help_key = "meta.field.npm_url.help",
            key = "panel_url",
            label = "",
            label_key = "meta.field.panel_url.label",
            placeholder_key = "meta.field.panel_url.placeholder",
            required = true,
            type = "text",
          },
          {
            key = "email",
            label = "",
            label_key = "meta.field.email.label",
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
            help_key = "meta.field.totp_secret.help",
            key = "totp_secret",
            label = "",
            label_key = "meta.field.totp_secret.label",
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
        id = "nginx_proxy_manager",
        name = "Nginx Proxy Manager",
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

local function join_url(base, path, query)
  local endpoint = base .. "/" .. string.gsub(path, "^/+", "")
  if query and next(query) ~= nil then
    endpoint = endpoint .. "?" .. lactssl.encoding.form_encode(query)
  end
  return endpoint
end

local function request_token(cfg, endpoint, payload)
  local response, err = lactssl.http.request({
    method = "POST",
    url = endpoint,
    json = payload,
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "npm returned HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
  end
  local result = lactssl.json.decode(response.body)
  if type(result) ~= "table" then return nil, "npm returned invalid JSON" end
  return result, nil
end

local function login(cfg)
  local base = base_url(cfg)
  local email = lactssl.cfg.string(cfg, "email", "")
  local password = lactssl.cfg.string(cfg, "password", "")
  if base == "" then return nil, "panel_url is required" end
  if email == "" or password == "" then return nil, "email and password are required" end
  local initial, err = request_token(cfg, base .. "/api/tokens", {
    identity = email,
    secret = password,
  })
  if err then return nil, err end
  if initial.token and initial.token ~= "" then return initial.token, nil end
  if not initial.requires_2fa or not initial.challenge_token then
    return nil, "npm login failed"
  end
  local secret = lactssl.cfg.string(cfg, "totp_secret", "")
  if secret == "" then return nil, "npm requires 2FA but totp_secret is empty" end
  local code, otpErr = lactssl.otp.totp(secret, 6, 30)
  if otpErr then return nil, otpErr end
  local completed, loginErr = request_token(cfg, base .. "/api/tokens/2fa", {
    challenge_token = initial.challenge_token,
    code = code,
  })
  if loginErr then return nil, loginErr end
  if not completed.token or completed.token == "" then return nil, "npm login failed" end
  return completed.token, nil
end

local function request(cfg, token, method, path, query, payload)
  local headers = { ["Authorization"] = "Bearer " .. token }
  local req = {
    method = method,
    url = join_url(base_url(cfg), path, query),
    headers = headers,
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
  }
  if payload ~= nil then req.json = payload end
  local response, err = lactssl.http.request(req)
  if err then return nil, err end
  if not response.ok then
    return nil, "npm returned HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
  end
  if response.body == "" then return nil, nil end
  return lactssl.json.decode(response.body), nil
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

local function ensure_certificate(cfg, token, label, domains)
  local list, err = request(cfg, token, "GET", "/api/nginx/certificates", { query = label }, nil)
  if err then return nil, err end
  if type(list) == "table" then
    for _, item in ipairs(list) do
      if item.provider == "other" and item.nice_name == label then return item, nil end
    end
  end
  local created, createErr = request(cfg, token, "POST", "/api/nginx/certificates", nil, {
    provider = "other",
    nice_name = label,
    domain_names = domains,
  })
  if createErr then return nil, createErr end
  return created, nil
end

local function upload_certificate(cfg, token, id, cert)
  local response, err = lactssl.http.multipart({
    method = "POST",
    url = join_url(base_url(cfg), "/api/nginx/certificates/" .. tostring(id) .. "/upload"),
    headers = { ["Authorization"] = "Bearer " .. token },
    files = {
      { field = "certificate", filename = "fullchain.pem", content = cert.fullchain_pem or "", content_type = "application/x-pem-file" },
      { field = "certificate_key", filename = "privkey.pem", content = cert.key_pem or "", content_type = "application/x-pem-file" },
      { field = "intermediate_certificate", filename = "chain.pem", content = lactssl.util.chain_pem(cert.fullchain_pem or ""), content_type = "application/x-pem-file" },
    },
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "npm upload returned HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
  end
  return true
end

local function domain_match(left, right)
  left = string.lower(lactssl.util.trim(left or ""))
  right = string.lower(lactssl.util.trim(right or ""))
  if left == "" or right == "" then return false end
  if left == right then return true end
  local function wildcard(pattern, host)
    if string.sub(pattern, 1, 2) ~= "*." then return false end
    local suffix = string.sub(pattern, 2)
    if string.sub(host, -#suffix) ~= suffix then return false end
    local label = string.sub(host, 1, #host - #suffix)
    return label ~= "" and not string.find(label, ".", 1, true)
  end
  return wildcard(left, right) or wildcard(right, left)
end

local function matches_any(left, right)
  for _, a in ipairs(left) do
    for _, b in ipairs(right) do
      if domain_match(a, b) then return true end
    end
  end
  return false
end

local function resolve_hosts(cfg, token, cert)
  local hosts, err = request(cfg, token, "GET", "/api/nginx/proxy-hosts", { expand = "certificate" }, nil)
  if err then return nil, err end
  if type(hosts) ~= "table" then return nil, "npm proxy-host list is invalid" end
  local selected = lactssl.cfg.list(cfg, "proxy_hosts")
  if #selected == 0 then
    local domains = cert_domains(cert)
    local out = {}
    for _, host in ipairs(hosts) do
      if matches_any(domains, host.domain_names or {}) then out[#out + 1] = host end
    end
    return out, nil
  end
  local byID = {}
  for _, host in ipairs(hosts) do byID[tonumber(host.id)] = host end
  local out, seen = {}, {}
  for _, value in ipairs(selected) do
    local id = tonumber(value)
    if id and id > 0 then
      if not seen[id] then
        seen[id] = true
        out[#out + 1] = byID[id] or { id = id }
      end
    else
      local matched = false
      for _, host in ipairs(hosts) do
        if matches_any({ value }, host.domain_names or {}) and not seen[tonumber(host.id)] then
          seen[tonumber(host.id)] = true
          out[#out + 1] = host
          matched = true
        end
      end
      if not matched then return nil, "npm proxy host not found: " .. value end
    end
  end
  return out, nil
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local token, err = login(cfg)
  if err then return nil, err end
  local cert = ctx.certificate or {}
  local domains = cert_domains(cert)
  local label = lactssl.cfg.string(cfg, "certificate_label", "")
  if label == "" then
    label = "lactssl_" .. string.gsub(domains[1] or "certificate", "[^a-z0-9]+", "_")
  end
  local certificate, certErr = ensure_certificate(cfg, token, label, domains)
  if certErr then return nil, certErr end
  local certID = certificate and tonumber(certificate.id) or nil
  if not certID or certID <= 0 then return nil, "npm did not return a certificate id" end
  local _, uploadErr = upload_certificate(cfg, token, certID, cert)
  if uploadErr then return nil, uploadErr end
  local hosts, hostErr = resolve_hosts(cfg, token, cert)
  if hostErr then return nil, hostErr end
  if #hosts == 0 then return nil, "no npm proxy hosts matched" end
  local errors = {}
  for _, host in ipairs(hosts) do
    local _, assignErr = request(cfg, token, "PUT", "/api/nginx/proxy-hosts/" .. tostring(host.id), nil, {
      certificate_id = certID,
    })
    if assignErr then errors[#errors + 1] = tostring(host.id) .. ": " .. assignErr end
  end
  if #errors > 0 then return nil, "partial failed: " .. table.concat(errors, "; ") end
  return true
end

return plugin
