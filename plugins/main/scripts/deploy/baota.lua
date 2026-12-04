local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "BT Panel",
  version = "1.0.0",
  deployers = {
    {
      id = "baota",
      name = "BT Panel",
      capabilities = { "plan-v1", "dynamic-options-v1" },
      fields = {
        { key = "panel_url", label_key = "meta.field.panel_url.label", type = "text", required = true, placeholder_key = "meta.field.panel_url.placeholder", help_key = "meta.field.panel_url.help" },
        { key = "api_secret", label_key = "meta.field.panel_api_secret.label", type = "password", secret = true, required = true, help_key = "meta.field.panel_api_secret.help" },
        {
          key = "skip_verify",
          label_key = "meta.field.skip_verify.label",
          type = "select",
          default = "false",
          options = {
            { value = "false", label_key = "meta.field.skip_verify.option.false" },
            { value = "true", label_key = "meta.field.skip_verify.option.true" },
          },
        },
      },
      deploy_fields = {
        {
          key = "target",
          label_key = "meta.field.deploy_target.label",
          type = "select",
          default = "site",
          help_key = "meta.field.deploy_target.help",
          options = {
            { value = "site", label_key = "meta.field.deploy_target.option.site" },
            { value = "panel", label_key = "meta.field.deploy_target.option.panel" },
            { value = "docker", label_key = "meta.field.deploy_target.option.docker" },
          },
        },
        {
          key = "sites",
          label_key = "meta.field.sites.label",
          type = "text",
          help_key = "meta.field.baota_deploy_sites.help",
          options_source = "baota_sites",
          multiple = true,
          show_if = { key = "target", values = { "site", "docker" } },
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

local function base_url(cfg)
  return lactssl.util.trim_right(lactssl.cfg.string(cfg, "panel_url", ""), "/")
end

local function request_raw(cfg, api_path, action, data)
  local secret = lactssl.cfg.string(cfg, "api_secret", "")
  local base = base_url(cfg)
  if base == "" then return nil, "panel_url is required" end
  if secret == "" then return nil, "api_secret is required" end
  local timestamp = tostring(lactssl.time.now())
  data = data or {}
  data.request_time = timestamp
  data.request_token = lactssl.crypto.md5(timestamp .. lactssl.crypto.md5(secret))
  local endpoint = base .. api_path
  if action and action ~= "" then
    endpoint = endpoint .. "?action=" .. lactssl.encoding.url_encode(action)
  end
  local response, err = lactssl.http.request({
    method = "POST",
    url = endpoint,
    body = lactssl.encoding.form_encode(data),
    content_type = "application/x-www-form-urlencoded",
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "bt panel returned HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
  end
  return response.body, nil
end

local function request_ok(cfg, api_path, action, data)
  local body, err = request_raw(cfg, api_path, action, data)
  if err then return nil, err end
  local result = lactssl.json.decode(body)
  if type(result) ~= "table" or not result.status then
    local message = type(result) == "table" and result.msg or nil
    if not message or message == "" then
      message = tostring(body)
    end
    return nil, "bt panel error: " .. tostring(message)
  end
  return true, nil
end

local function site_names(cert)
  local out = {}
  for _, value in ipairs(cert.domains or {}) do out[#out + 1] = value end
  return out
end

local function deploy_site(cfg, cert)
  local sites = lactssl.cfg.list(cfg, "sites")
  if #sites == 0 then sites = site_names(cert) end
  if #sites == 0 then return nil, "no sites to deploy" end
  local errors = {}
  for _, site in ipairs(sites) do
    local _, err = request_ok(cfg, "/site", "SetSSL", {
      type = "0",
      siteName = site,
      key = cert.key_pem or "",
      csr = cert.fullchain_pem or "",
    })
    if err then errors[#errors + 1] = site .. ": " .. err end
  end
  if #errors > 0 then return nil, "partial failed: " .. table.concat(errors, "; ") end
  return true
end

local function deploy_docker(cfg, cert)
  local sites = lactssl.cfg.list(cfg, "sites")
  if #sites == 0 then return nil, "no docker sites to deploy" end
  local errors = {}
  for _, site in ipairs(sites) do
    local _, err = request_ok(cfg, "/mod/docker/com/set_ssl", "", {
      key = cert.key_pem or "",
      csr = cert.fullchain_pem or "",
      siteName = site,
    })
    if err then errors[#errors + 1] = site .. ": " .. err end
  end
  if #errors > 0 then return nil, "partial failed: " .. table.concat(errors, "; ") end
  return true
end

local function deploy_panel(cfg, cert)
  return request_ok(cfg, "/config", "SavePanelSSL", {
    privateKey = cert.key_pem or "",
    certPem = cert.fullchain_pem or "",
  })
end

local function list_sites(cfg, target, query)
  local body, err
  if target == "docker" then
    local data = { p = "1", row = "1000", type = "all" }
    if query and query ~= "" then data.query = query end
    body, err = request_raw(cfg, "/mod/docker/com/get_site_list", "", data)
  else
    local data = { p = "1", limit = "1000", type = "-1", order = "id desc" }
    if query and query ~= "" then data.search = query end
    body, err = request_raw(cfg, "/data?action=getData&table=sites", "", data)
  end
  if err then return nil, err end
  local envelope = lactssl.json.decode(body)
  if type(envelope) ~= "table" then return nil, "invalid site list response" end
  if envelope.status == false then
    return nil, "bt panel error: " .. tostring(envelope.msg or body)
  end
  local data = envelope.data
  if data == nil then return {}, nil end
  if type(data) == "table" and type(data.data) == "table" then data = data.data end
  local options, seen = {}, {}
  for _, item in ipairs(data) do
    local name = nil
    if type(item) == "string" then
      name = item
    elseif type(item) == "table" then
      name = item.name or item.site_name or item.siteName or item.site
    end
    name = lactssl.util.trim(name or "")
    if name ~= "" and not seen[name] then
      seen[name] = true
      options[#options + 1] = { label = name, value = name }
    end
  end
  return options, nil
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local target = lactssl.cfg.string(cfg, "target", "site")
  if target == "" then target = "site" end
  if target == "site" then
    return deploy_site(cfg, ctx.certificate or {})
  elseif target == "docker" then
    return deploy_docker(cfg, ctx.certificate or {})
  elseif target == "panel" then
    return deploy_panel(cfg, ctx.certificate or {})
  end
  return nil, "invalid deploy target: " .. target
end

function plugin.options(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local target = lactssl.cfg.string(cfg, "target", "site")
  if target == "" then target = "site" end
  if target == "panel" then return nil, "dynamic options are not supported for panel target" end
  return list_sites(cfg, target, ctx.query or "")
end

function plugin.plan(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local target = lactssl.cfg.string(cfg, "target", "site")
  if target == "" then target = "site" end
  if target == "panel" then return { ok = true, field = "sites", multiple = true, objects = {} } end
  local options, err = list_sites(cfg, target, "")
  if err then return nil, err end
  local objects = {}
  for _, option in ipairs(options) do
    objects[#objects + 1] = { value = option.value, name = option.label, domains = { option.value } }
  end
  return { ok = true, field = "sites", multiple = true, objects = objects }
end

return plugin
