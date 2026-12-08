-- lactssl-plugin-files: {"i18n.json":"0322a9ec9fadfb18c5f322251b294e94899afc30d76579fa17fee1602204c6fe","plugin.json":"dc4e9d24f61bf716412f20bf508efec997ee4399d3441f7cbef910e076345597"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "plesk",
  name = "Plesk",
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
            help_key = "meta.field.plesk_domains.help",
            key = "domains",
            label = "",
            label_key = "meta.field.plesk_domains.label",
            type = "text",
          },
        },
        fields = {
          {
            key = "url",
            label = "",
            label_key = "meta.field.plesk_url.label",
            placeholder_key = "meta.field.plesk_url.placeholder",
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
        id = "plesk",
        name = "Plesk",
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

local function login(cfg)
  local base = base_url(cfg)
  local username = lactssl.cfg.string(cfg, "username", "")
  local password = lactssl.cfg.string(cfg, "password", "")
  if base == "" then return nil, "url is required" end
  if username == "" or password == "" then return nil, "username and password are required" end
  local response, err = lactssl.http.multipart({
    method = "POST",
    url = base .. "/login_up.php",
    headers = { ["Origin"] = base },
    fields = { login_name = username, passwd = password, locale_id = "default" },
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
  })
  if err then return nil, err end
  if not response.ok and response.status ~= 303 then
    return nil, "plesk login returned HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
  end
  local cookie = response.headers["set-cookie"] or ""
  local session = string.match(cookie, "PLESKSESSID=([^;]+)")
  if not session or session == "" then
    return nil, "plesk login failed: PLESKSESSID missing"
  end
  return session, nil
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

local function list_domains(cfg)
  local base = base_url(cfg)
  local username = lactssl.cfg.string(cfg, "username", "")
  local password = lactssl.cfg.string(cfg, "password", "")
  local response, err = lactssl.http.request({
    method = "GET",
    url = base .. "/api/v2/domains",
    headers = { ["Authorization"] = lactssl.util.basic_auth(username, password) },
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "plesk returned HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
  end
  local list = lactssl.json.decode(response.body)
  if type(list) ~= "table" then return nil, "plesk domain list is invalid" end
  return list, nil
end

local function resolve_domains(cfg, cert)
  local list, err = list_domains(cfg)
  if err then return nil, err end
  local selected = lactssl.cfg.list(cfg, "domains")
  if #selected == 0 then selected = cert_domains(cert) end
  if #selected == 0 then return nil, "no plesk domains selected" end
  local out, seen = {}, {}
  for _, value in ipairs(selected) do
    local id = tonumber(value)
    if id and id > 0 then
      for _, item in ipairs(list) do
        if tonumber(item.id) == id and not seen[id] then
          seen[id] = true
          out[#out + 1] = item
        end
      end
    else
      local matched = false
      for _, item in ipairs(list) do
        if domain_match(item.name or "", value) and not seen[tonumber(item.id)] then
          seen[tonumber(item.id)] = true
          out[#out + 1] = item
          matched = true
        end
      end
      if not matched then return nil, "plesk domain not found: " .. value end
    end
  end
  return out, nil
end

local function upload_domain(cfg, session, domainID, cert)
  local base = base_url(cfg)
  local detailURL = base .. "/modules/sslit/index.php/index/certificate/id/" .. tostring(domainID)
  local detail, err = lactssl.http.request({
    method = "GET",
    url = detailURL,
    headers = { ["Cookie"] = "PLESKSESSID=" .. session },
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
  })
  if err then return nil, err end
  if not detail.ok then
    return nil, "plesk detail returned HTTP " .. tostring(detail.status)
  end
  local token = string.match(detail.body, 'forgery_protection_token" content="([^"]+)"')
  if not token or token == "" then return nil, "plesk forgery token missing" end
  local content = lactssl.util.trim(cert.fullchain_pem or "") .. "\n" .. lactssl.util.trim(cert.key_pem or "") .. "\n"
  local response, uploadErr = lactssl.http.multipart({
    method = "POST",
    url = base .. "/modules/sslit/index.php/index/upload/",
    headers = {
      ["Cookie"] = "PLESKSESSID=" .. session,
      ["Origin"] = base,
      ["Referer"] = detailURL,
      ["X-Forgery-Protection-Token"] = token,
    },
    fields = { id = tostring(domainID), fileName = "cert.pem" },
    files = {
      { field = "fileContent", filename = "cert.pem", content = content, content_type = "application/x-pem-file" },
    },
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
  })
  if uploadErr then return nil, uploadErr end
  if not response.ok then
    return nil, "plesk upload returned HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
  end
  if response.body and lactssl.util.trim(response.body) ~= "" then
    local result = lactssl.json.decode(response.body)
    if type(result) ~= "table" or result.status ~= "success" then
      return nil, "plesk upload failed: " .. tostring(response.body)
    end
  end
  return true
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local session, err = login(cfg)
  if err then return nil, err end
  local domains, resolveErr = resolve_domains(cfg, ctx.certificate or {})
  if resolveErr then return nil, resolveErr end
  if #domains == 0 then return nil, "no plesk domains matched" end
  local errors = {}
  for _, item in ipairs(domains) do
    local _, uploadErr = upload_domain(cfg, session, item.id, ctx.certificate or {})
    if uploadErr then errors[#errors + 1] = tostring(item.id) .. "(" .. tostring(item.name) .. "): " .. uploadErr end
  end
  if #errors > 0 then return nil, "partial failed: " .. table.concat(errors, "; ") end
  return true
end

return plugin
