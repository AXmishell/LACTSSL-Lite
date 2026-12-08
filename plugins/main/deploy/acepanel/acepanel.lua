-- lactssl-plugin-files: {"i18n.json":"83b123cbc2f74855058a5e7abd2b5f2c60f3ed50164f9797376a95758e7dd8cf","plugin.json":"a33923ede589728e50c69bb6dfa79138dda7c6803b71dd244f1195917a31b6f3"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "acepanel",
  name = "AcePanel",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "deployer", version = "1", methods = { "deploy" } },
    { name = "planner", version = "1", methods = { "plan" } },
  },
  permissions = { "network:http", "network:https", "network:private" },
  metadata = {
    deployers = {
      {
        object_rules = {
          {
            field = "websites",
            multiple = true,
            fallback = true,
            kind = "site",
            show_if = { key = "target", value = "site" },
          },
          {
            singleton = true,
            kind = "panel",
            show_if = { key = "target", value = "panel" },
          },
        },
        deploy_fields = {
          {
            default = "site",
            help_key = "meta.field.deploy_target.help",
            key = "target",
            label = "",
            label_key = "meta.field.deploy_target.label",
            options = {
              {
                label = "",
                label_key = "meta.field.deploy_target.option.site",
                value = "site",
              },
              {
                label = "",
                label_key = "meta.field.deploy_target.option.panel",
                value = "panel",
              },
            },
            type = "select",
          },
          {
            help_key = "meta.field.acepanel_websites.help",
            key = "websites",
            label = "",
            label_key = "meta.field.acepanel_websites.label",
            show_if = {
              key = "target",
              value = "site",
            },
            type = "text",
          },
          {
            default = "true",
            key = "enable_https",
            label = "",
            label_key = "meta.field.enable_https.label",
            show_if = {
              key = "target",
              value = "site",
            },
            type = "switch",
          },
        },
        fields = {
          {
            help_key = "meta.field.acepanel_url.help",
            key = "panel_url",
            label = "",
            label_key = "meta.field.panel_url.label",
            placeholder_key = "meta.field.panel_url.placeholder",
            required = true,
            type = "text",
          },
          {
            help_key = "meta.field.acepanel_token_id.help",
            key = "token_id",
            label = "",
            label_key = "meta.field.acepanel_token_id.label",
            required = true,
            type = "number",
          },
          {
            help_key = "meta.field.acepanel_access_token.help",
            key = "access_token",
            label = "",
            label_key = "meta.field.acepanel_access_token.label",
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
        id = "acepanel",
        name = "AcePanel",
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

local function token(cfg)
  local id = tonumber(lactssl.cfg.string(cfg, "token_id", ""))
  local access = lactssl.cfg.string(cfg, "access_token", "")
  if not id or id <= 0 then return nil, nil, "token_id is required" end
  if access == "" then return nil, nil, "access_token is required" end
  return id, access, nil
end

local function sign_request(method, path, rawQuery, body, tokenID, accessToken)
  local canonical = method .. "\n" .. path .. "\n" .. (rawQuery or "") .. "\n" .. lactssl.crypto.sha256(body)
  local timestamp = tostring(lactssl.time.now())
  local stringToSign = "HMAC-SHA256\n" .. timestamp .. "\n" .. lactssl.crypto.sha256(canonical)
  local signature = lactssl.crypto.hmac_sha256(accessToken, stringToSign)
  return signature, timestamp
end

local function request(cfg, method, path, query, payload)
  local base = base_url(cfg)
  local tokenID, accessToken, err = token(cfg)
  if err then return nil, err end
  local body = ""
  if payload ~= nil then body = lactssl.json.encode(payload) end
  local rawQuery = ""
  local endpoint = base .. path
  if query and next(query) ~= nil then
    rawQuery = lactssl.encoding.form_encode(query)
    endpoint = endpoint .. "?" .. rawQuery
  end
  local signature, timestamp = sign_request(method, path, rawQuery, body, tokenID, accessToken)
  local headers = {
    ["X-Timestamp"] = timestamp,
    ["Authorization"] = "HMAC-SHA256 Credential=" .. tostring(tokenID) .. ", Signature=" .. signature,
  }
  local req = {
    method = method,
    url = endpoint,
    headers = headers,
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
  }
  if payload ~= nil then
    req.body = body
    req.content_type = "application/json"
  end
  local response, httpErr = lactssl.http.request(req)
  if httpErr then return nil, httpErr end
  local result = lactssl.json.decode(response.body)
  if type(result) ~= "table" then
    return nil, "acepanel returned invalid JSON"
  end
  local code = result.code
  if not response.ok or (code ~= 0 and code ~= 200) then
    local message = result.message
    if not message or message == "" then message = result.msg end
    if not message or message == "" then
      message = "HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
    end
    return nil, "acepanel error: " .. tostring(message)
  end
  return result.data, nil
end

local function get_websites(cfg)
  local all, seen = {}, {}
  for page = 1, 20 do
    local data, err = request(cfg, "GET", "/api/website", {
      limit = 100,
      page = page,
      type = "all",
    }, nil)
    if err then return nil, err end
    local items = type(data) == "table" and data.items or {}
    local total = type(data) == "table" and tonumber(data.total) or 0
    local added = 0
    for _, item in ipairs(items) do
      local id = tonumber(item.id) or 0
      if id > 0 and not seen[id] then
        seen[id] = true
        all[#all + 1] = item
        added = added + 1
      end
    end
    if #items == 0 or added == 0 or (total > 0 and #all >= total) or #items < 100 then
      break
    end
  end
  return all, nil
end

local function panel_version(cfg)
  local data, err = request(cfg, "GET", "/api/home/system_info", nil, nil)
  if err or type(data) ~= "table" then return "" end
  return lactssl.util.trim(data.panel_version or "")
end

local function version_at_least(left, right)
  if not left or left == "" then return false end
  local function parse(value)
    local out = {}
    for part in string.gmatch(value, "[^.]+") do
      local number = tonumber(part)
      if not number then return nil end
      out[#out + 1] = number
    end
    return out
  end
  local a, b = parse(left), parse(right)
  if not a or not b then return false end
  while #a < #b do a[#a + 1] = 0 end
  while #b < #a do b[#b + 1] = 0 end
  for index = 1, #a do
    if a[index] > b[index] then return true end
    if a[index] < b[index] then return false end
  end
  return true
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

local function matches_any(domains, targets)
  for _, left in ipairs(domains) do
    for _, right in ipairs(targets) do
      if domain_match(left, right) then return true end
    end
  end
  return false
end

local function resolve_websites(websites, selected, certDomains)
  local out, seen = {}, {}
  if #selected == 0 then
    for _, item in ipairs(websites) do
      local targets = {}
      for _, value in ipairs(item.domains or {}) do targets[#targets + 1] = value end
      targets[#targets + 1] = item.name or ""
      if matches_any(certDomains, targets) then
        out[#out + 1] = item
      end
    end
    return out, nil
  end
  for _, value in ipairs(selected) do
    local id = tonumber(value)
    if id and id > 0 then
      local found = false
      for _, item in ipairs(websites) do
        if tonumber(item.id) == id then
          if not seen[id] then
            seen[id] = true
            out[#out + 1] = item
          end
          found = true
          break
        end
      end
      if not found then return nil, "acepanel website not found: " .. value end
    else
      local matched = false
      for _, item in ipairs(websites) do
        local name = lactssl.util.trim(item.name or "")
        local targets = { name }
        for _, domain in ipairs(item.domains or {}) do targets[#targets + 1] = domain end
        if matches_any({ value }, targets) or string.lower(name) == string.lower(value) then
          local itemID = tonumber(item.id) or 0
          if not seen[itemID] then
            seen[itemID] = true
            out[#out + 1] = item
          end
          matched = true
        end
      end
      if not matched then return nil, "acepanel website not found: " .. value end
    end
  end
  return out, nil
end

local function upload_certificate(cfg, cert)
  local data, err = request(cfg, "POST", "/api/cert/cert/upload", nil, {
    cert = cert.fullchain_pem or "",
    key = cert.key_pem or "",
  })
  if err then return nil, err end
  local id = type(data) == "table" and tonumber(data.id) or nil
  if not id or id <= 0 then return nil, "acepanel did not return a certificate id" end
  return id, nil
end

local function deploy_site(cfg, cert)
  local certID, err = upload_certificate(cfg, cert)
  if err then return nil, err end
  local websites, listErr = get_websites(cfg)
  if listErr then return nil, listErr end
  local selected = lactssl.cfg.list(cfg, "websites")
  local targets, resolveErr = resolve_websites(websites, selected, cert_domains(cert))
  if resolveErr then return nil, resolveErr end
  if #targets == 0 then return nil, "no acepanel websites matched" end
  local enableHTTPS = true
  local raw = lactssl.cfg.string(cfg, "enable_https", "")
  if raw ~= "" then enableHTTPS = lactssl.cfg.bool(cfg, "enable_https") end
  local version = panel_version(cfg)
  if version_at_least(version, "3.3.2") then
    local ids = {}
    for _, item in ipairs(targets) do ids[#ids + 1] = tonumber(item.id) end
    local _, deployErr = request(cfg, "POST", "/api/cert/cert/" .. tostring(certID) .. "/deploy", nil, {
      id = certID,
      website_ids = ids,
      enable_https = enableHTTPS,
    })
    if deployErr then return nil, deployErr end
    return true
  end
  local errors = {}
  for _, item in ipairs(targets) do
    local _, deployErr = request(cfg, "POST", "/api/cert/cert/" .. tostring(certID) .. "/deploy", nil, {
      id = certID,
      website_id = tonumber(item.id),
    })
    if deployErr then errors[#errors + 1] = tostring(item.name) .. ": " .. deployErr end
  end
  if #errors > 0 then return nil, "partial failed: " .. table.concat(errors, "; ") end
  return true
end

local function deploy_panel(cfg, cert)
  local data, err = request(cfg, "GET", "/api/setting", nil, nil)
  if err then return nil, err end
  local settings = type(data) == "table" and data or {}
  settings.acme = false
  settings.https = true
  settings.cert = cert.fullchain_pem or ""
  settings.key = cert.key_pem or ""
  local _, saveErr = request(cfg, "POST", "/api/setting", nil, settings)
  if saveErr then return nil, saveErr end
  return true
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local target = lactssl.cfg.string(cfg, "target", "site")
  if target == "" then target = "site" end
  local cert = ctx.certificate or {}
  if target == "site" then return deploy_site(cfg, cert) end
  if target == "panel" then return deploy_panel(cfg, cert) end
  return nil, "invalid deploy target: " .. target
end

function plugin.plan(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local target = lactssl.cfg.string(cfg, "target", "site")
  if target ~= "" and target ~= "site" then
    return { ok = true, field = "websites", multiple = true, objects = {} }
  end
  local websites, err = get_websites(cfg)
  if err then return nil, err end
  local objects = {}
  for _, item in ipairs(websites) do
    local value = lactssl.util.trim(item.name or "")
    local id = tonumber(item.id) or 0
    if value == "" and id > 0 then value = tostring(id) end
    if value ~= "" then
      local domains = {}
      for _, domain in ipairs(item.domains or {}) do domains[#domains + 1] = domain end
      if item.name and item.name ~= "" then domains[#domains + 1] = item.name end
      local identifiers = nil
      if id > 0 then identifiers = { tostring(id) } end
      objects[#objects + 1] = {
        value = value,
        name = item.name or "",
        domains = domains,
        identifiers = identifiers,
      }
    end
  end
  return { ok = true, field = "websites", multiple = true, objects = objects }
end

return plugin
