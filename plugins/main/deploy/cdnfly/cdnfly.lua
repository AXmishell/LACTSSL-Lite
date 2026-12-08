-- lactssl-plugin-files: {"i18n.json":"09a898434074c8661ff87d7fc443f8eac9cd4a0e5172400d4f0396c1ddb40f50","plugin.json":"82fa4646ecd57229161a8bb29600ec7fc42720ff1c74ef49f74e19b6d27e116e"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "cdnfly",
  name = "CDNfly",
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
            help_key = "meta.field.cdnfly_sites.help",
            key = "sites",
            label = "",
            label_key = "meta.field.cdnfly_sites.label",
            type = "text",
          },
          {
            help_key = "meta.field.cdnfly_cert_ids.help",
            key = "cert_ids",
            label = "",
            label_key = "meta.field.cdnfly_cert_ids.label",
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
            key = "url",
            label = "",
            label_key = "meta.field.cdnfly_url.label",
            placeholder_key = "meta.field.cdnfly_url.placeholder",
            required = true,
            type = "text",
          },
          {
            default = "apikey",
            key = "auth_type",
            label = "",
            label_key = "meta.field.cdnfly_auth_type.label",
            options = {
              {
                label = "",
                label_key = "meta.field.cdnfly_auth_type.option.apikey",
                value = "apikey",
              },
              {
                label = "",
                label_key = "meta.field.cdnfly_auth_type.option.password",
                value = "password",
              },
            },
            type = "select",
          },
          {
            help_key = "meta.field.cdnfly_api_key.help",
            key = "api_key",
            label = "",
            label_key = "meta.field.cdnfly_api_key.label",
            secret = true,
            show_if = {
              key = "auth_type",
              value = "apikey",
            },
            type = "password",
          },
          {
            key = "api_secret",
            label = "",
            label_key = "meta.field.cdnfly_api_secret.label",
            secret = true,
            show_if = {
              key = "auth_type",
              value = "apikey",
            },
            type = "password",
          },
          {
            key = "username",
            label = "",
            label_key = "meta.field.username.label",
            show_if = {
              key = "auth_type",
              value = "password",
            },
            type = "text",
          },
          {
            key = "password",
            label = "",
            label_key = "meta.field.password.label",
            secret = true,
            show_if = {
              key = "auth_type",
              value = "password",
            },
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
        id = "cdnfly",
        name = "CDNfly",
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
  return lactssl.util.trim_right(lactssl.cfg.string(cfg, "url", ""), "/")
end

local function join_url(base, path, query)
  local endpoint = base .. "/" .. string.gsub(path, "^/+", "")
  if query and next(query) ~= nil then
    endpoint = endpoint .. "?" .. lactssl.encoding.form_encode(query)
  end
  return endpoint
end

local function decode_result(response, body, require_code)
  if not response.ok then
    return nil, "cdnfly returned HTTP " .. tostring(response.status) .. ": " .. tostring(body)
  end
  local result = lactssl.json.decode(body)
  if type(result) ~= "table" then return nil, "cdnfly returned invalid JSON" end
  if require_code and result.code ~= 0 then
    return nil, "cdnfly error: " .. tostring(result.msg or body)
  end
  return result.data, nil
end

local function do_raw(cfg, method, path, query, payload)
  local req = {
    method = method,
    url = join_url(base_url(cfg), path, query),
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
  }
  if payload ~= nil then req.json = payload end
  local response, err = lactssl.http.request(req)
  if err then return nil, err end
  return decode_result(response, response.body, true)
end

local function login(cfg)
  if cfg._token and cfg._token ~= "" then return cfg._token end
  local username = lactssl.cfg.string(cfg, "username", "")
  local password = lactssl.cfg.string(cfg, "password", "")
  if username == "" or password == "" then return nil, "cdnfly username and password are required" end
  local data, err = do_raw(cfg, "POST", "/v1/login", nil, {
    account = username,
    password = password,
  })
  if err then return nil, err end
  if type(data) ~= "table" or not data.access_token or data.access_token == "" then
    return nil, "cdnfly login failed"
  end
  cfg._token = data.access_token
  return data.access_token, nil
end

local function request(cfg, method, path, query, payload)
  local authType = string.lower(lactssl.cfg.string(cfg, "auth_type", "apikey"))
  local headers
  if authType == "password" then
    local token, err = login(cfg)
    if err then return nil, err end
    headers = { ["Access-Token"] = token }
  else
    headers = {
      ["api-key"] = lactssl.cfg.string(cfg, "api_key", ""),
      ["api-secret"] = lactssl.cfg.string(cfg, "api_secret", ""),
    }
  end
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
  return decode_result(response, response.body, true)
end

local function list_sites(cfg)
  local all, seen = {}, {}
  for page = 1, 20 do
    local data, err = request(cfg, "GET", "/v1/sites", { limit = 100, page = page }, nil)
    if err then return nil, err end
    if type(data) ~= "table" then break end
    local added = 0
    for _, item in ipairs(data) do
      local id = tonumber(item.id) or 0
      if not seen[id] then
        seen[id] = true
        all[#all + 1] = item
        added = added + 1
      end
    end
    if #data < 100 or added == 0 then break end
  end
  return all, nil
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

local function site_domains(item)
  local out = {}
  for value in string.gmatch(item.domain or "", "%S+") do out[#out + 1] = value end
  return out
end

local function resolve_sites(cfg, cert)
  local sites, err = list_sites(cfg)
  if err then return nil, err end
  local selected = lactssl.cfg.list(cfg, "sites")
  if #selected == 0 then selected = cert_domains(cert) end
  if #selected == 0 then return nil, "no cdnfly sites selected" end
  local out, seen = {}, {}
  for _, value in ipairs(selected) do
    local id = tonumber(value)
    if id and id > 0 then
      for _, item in ipairs(sites) do
        if tonumber(item.id) == id and not seen[id] then
          seen[id] = true
          out[#out + 1] = item
        end
      end
    else
      local matched = false
      for _, item in ipairs(sites) do
        local itemID = tonumber(item.id) or 0
        local ok = false
        for _, domain in ipairs(site_domains(item)) do
          if domain_match(domain, value) then
            ok = true
            break
          end
        end
        if ok and not seen[itemID] then
          seen[itemID] = true
          out[#out + 1] = item
          matched = true
        end
      end
      if not matched then return nil, "cdnfly site not found: " .. value end
    end
  end
  return out, nil
end

local function update_cert(cfg, id, cert)
  return request(cfg, "PUT", "/v1/certs/" .. tostring(id), nil, {
    cert = cert.fullchain_pem or "",
    key = cert.key_pem or "",
  })
end

local function create_cert(cfg, name, cert)
  local data, err = request(cfg, "POST", "/v1/certs", nil, {
    name = name,
    type = "custom",
    cert = cert.fullchain_pem or "",
    key = cert.key_pem or "",
  })
  if err then return nil, err end
  if type(data) == "table" and tonumber(data.id) and tonumber(data.id) > 0 then
    return tonumber(data.id), nil
  end
  local list, listErr = request(cfg, "GET", "/v1/certs", { name = name }, nil)
  if listErr then return nil, listErr end
  if type(list) == "table" and #list > 0 and tonumber(list[1].id) then
    return tonumber(list[1].id), nil
  end
  return nil, "cdnfly did not return a certificate id"
end

local function update_site(cfg, item, cert, certName)
  local detail = item
  local data, err = request(cfg, "GET", "/v1/sites/" .. tostring(item.id), nil, nil)
  if not err and type(data) == "table" then detail = data end
  local listen = detail.https_listen
  if type(listen) == "string" then listen = lactssl.json.decode(listen) end
  local certID = type(listen) == "table" and tonumber(listen.cert) or 0
  if certID and certID > 0 then
    return update_cert(cfg, certID, cert)
  end
  if not certName or certName == "" then
    local first = cert_domains(cert)[1] or "certificate"
    local prefix = "lactssl-" .. string.gsub(first, "[^a-z0-9]+", "-")
    certName = prefix .. "-" .. lactssl.time.format(lactssl.time.now(), "20060102150405")
  end
  local newID, createErr = create_cert(cfg, certName, cert)
  if createErr then return nil, createErr end
  return request(cfg, "PUT", "/v1/sites", nil, {
    id = tonumber(item.id),
    https_listen = { cert = newID },
  })
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local base = base_url(cfg)
  if base == "" then return nil, "cdnfly url is required" end
  local authType = string.lower(lactssl.cfg.string(cfg, "auth_type", "apikey"))
  if authType == "apikey" then
    if lactssl.cfg.string(cfg, "api_key", "") == "" or lactssl.cfg.string(cfg, "api_secret", "") == "" then
      return nil, "cdnfly api_key and api_secret are required"
    end
  elseif authType == "password" then
    if lactssl.cfg.string(cfg, "username", "") == "" or lactssl.cfg.string(cfg, "password", "") == "" then
      return nil, "cdnfly username and password are required"
    end
  else
    return nil, "invalid cdnfly auth_type: " .. authType
  end

  local cert = ctx.certificate or {}
  local errors = {}
  local certIDs = lactssl.cfg.list(cfg, "cert_ids")
  for _, raw in ipairs(certIDs) do
    local id = tonumber(raw)
    if not id or id <= 0 then return nil, "invalid cdnfly cert id: " .. raw end
    local _, err = update_cert(cfg, id, cert)
    if err then errors[#errors + 1] = raw .. ": " .. err end
  end

  local sites
  if #certIDs == 0 or #lactssl.cfg.list(cfg, "sites") > 0 then
    local resolveErr
    sites, resolveErr = resolve_sites(cfg, cert)
    if resolveErr then return nil, resolveErr end
  end
  if #certIDs == 0 and #sites == 0 then return nil, "no cdnfly sites matched" end
  local certName = lactssl.cfg.string(cfg, "cert_name", "")
  for _, item in ipairs(sites or {}) do
    local _, err = update_site(cfg, item, cert, certName)
    if err then errors[#errors + 1] = tostring(item.id) .. "(" .. tostring(item.domain) .. "): " .. err end
  end
  if #errors > 0 then return nil, "partial failed: " .. table.concat(errors, "; ") end
  return true
end

return plugin
