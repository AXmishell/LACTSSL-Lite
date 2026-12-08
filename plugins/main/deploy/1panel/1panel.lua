-- lactssl-plugin-files: {"i18n.json":"5d21ee32538e7c1282dcf242be27bd2d3df886d86248aadb6273602f5dac2024","icon.svg":"eb0d9ccc8e6bcf7be40b93483059d169f34dee7a812a50fb8803d7606d4e162f","plugin.json":"c4aa10f23c20bd3bbabb7a263e57aa35c80280de5effce06b294ca782d3644c4"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "1panel",
  name = "1Panel",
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
            field = "website",
            fallback = false,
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
            help_key = "meta.field.website.help",
            key = "website",
            label = "",
            label_key = "meta.field.website.label",
            show_if = {
              key = "target",
              value = "site",
            },
            type = "text",
          },
          {
            default = "Enable",
            help_key = "meta.field.ssl_mode.help",
            key = "ssl_mode",
            label = "",
            label_key = "meta.field.ssl_mode.label",
            options = {
              {
                label = "",
                label_key = "meta.field.ssl_mode.option.enable",
                value = "Enable",
              },
              {
                label = "",
                label_key = "meta.field.ssl_mode.option.mux",
                value = "Mux",
              },
            },
            show_if = {
              key = "target",
              value = "panel",
            },
            type = "select",
          },
        },
        fields = {
          {
            help_key = "meta.field.panel_url.help",
            key = "panel_url",
            label = "",
            label_key = "meta.field.panel_url.label",
            placeholder_key = "meta.field.panel_url.placeholder",
            required = true,
            type = "text",
          },
          {
            help_key = "meta.field.panel_api_key.help",
            key = "api_key",
            label = "",
            label_key = "meta.field.panel_api_key.label",
            required = true,
            secret = true,
            type = "password",
          },
          {
            default = "v2",
            key = "api_version",
            label = "",
            label_key = "meta.field.api_version.label",
            help_key = "meta.field.api_version.help.onepanel",
            options = {
              {
                label = "v2",
                value = "v2",
              },
              {
                label = "v1",
                value = "v1",
              },
            },
            type = "select",
          },
          {
            help_key = "meta.field.onepanel_node.help",
            key = "panel_node",
            label = "",
            label_key = "meta.field.onepanel_node.label",
            show_if = {
              key = "api_version",
              value = "v2",
            },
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
        id = "1panel",
        name = "1Panel",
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

local function api_version(cfg)
  if lactssl.cfg.string(cfg, "api_version", "") == "v1" then return "v1" end
  return "v2"
end

local function node_name(cfg)
  return lactssl.util.trim(lactssl.cfg.string(cfg, "panel_node", ""))
end

-- 1Panel v2 推荐 HMAC-SHA256 签名，同时仍兼容旧版 v2 的 MD5 签名。
local function auth_headers(cfg, version, signature)
  local apiKey = lactssl.cfg.string(cfg, "api_key", "")
  local timestamp = tostring(lactssl.time.now())
  local headers = { ["1Panel-Timestamp"] = timestamp }
  if signature == "md5" then
    headers["1Panel-Token"] = lactssl.crypto.md5("1panel" .. apiKey .. timestamp)
  else
    headers["1Panel-Token"] = lactssl.crypto.hmac_sha256(apiKey, "1panel:" .. timestamp)
  end
  if version == "v2" then
    headers["1Panel-Signature-Version"] = signature
    local node = node_name(cfg)
    if node ~= "" then headers["CurrentNode"] = node end
  end
  return headers
end

local function api_error(response, result)
  if result.message and result.message ~= "" then
    return "1panel error " .. tostring(result.code) .. ": " .. tostring(result.message)
  end
  return "1panel returned HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
end

local function auth_failure(response, result)
  return response.status == 401 or result.code == 401
end

local function request(cfg, method, path, payload)
  local base = base_url(cfg)
  local apiKey = lactssl.cfg.string(cfg, "api_key", "")
  if base == "" then return nil, "panel_url is required" end
  if apiKey == "" then return nil, "api_key is required" end
  local version = api_version(cfg)
  local url = base .. "/api/" .. version .. path
  -- v2 默认使用 HMAC-SHA256；旧版 v2 只支持 MD5，鉴权失败时自动回退。
  local signatures = { "hmac-sha256", "md5" }
  if version == "v1" then signatures = { "md5" } end
  local lastErr = nil
  for index, signature in ipairs(signatures) do
    local req = {
      method = method,
      url = url,
      headers = auth_headers(cfg, version, signature),
      timeout_ms = 30000,
      skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
    }
    if payload ~= nil then req.json = payload end
    local response, err = lactssl.http.request(req)
    if err then return nil, err end
    local result = lactssl.json.decode(response.body)
    if type(result) ~= "table" then
      return nil, "1panel returned invalid JSON"
    end
    if response.ok and result.code == 200 then
      return result.data, nil
    end
    lastErr = api_error(response, result)
    if index >= #signatures or not auth_failure(response, result) then
      return nil, lastErr
    end
  end
  return nil, lastErr
end

local function website_id_from_target(cfg, target)
  local id = tonumber(target)
  if id and id > 0 then return id, nil end
  local data, err = request(cfg, "POST", "/websites/search", {
    page = 1,
    pageSize = 100,
    name = target,
    order = "null",
    orderBy = "created_at",
  })
  if err then return nil, err end
  local items = type(data) == "table" and data.items or {}
  local lower = string.lower(target)
  for _, item in ipairs(items) do
    if string.lower(item.primaryDomain or "") == lower or string.lower(item.alias or "") == lower then
      return item.id, nil
    end
  end
  if #items == 1 then return items[1].id, nil end
  return nil, "1panel website not found: " .. target
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local target = lactssl.cfg.string(cfg, "target", "site")
  if target == "" then target = "site" end
  local cert = ctx.certificate or {}
  if target == "panel" then
    local version = api_version(cfg)
    local sslMode = lactssl.cfg.string(cfg, "ssl_mode", "Enable")
    if sslMode == "" then sslMode = "Enable" end
    local apiPath = "/core/settings/ssl/update"
    if version == "v1" then
      sslMode = "enable"
      apiPath = "/settings/ssl/update"
    end
    local _, err = request(cfg, "POST", apiPath, {
      cert = cert.fullchain_pem or "",
      key = cert.key_pem or "",
      domain = cert.domain or "",
      ssl = sslMode,
      sslID = 0,
      sslType = "import-paste",
    })
    if err then return nil, err end
    return true
  elseif target == "site" then
    local website = lactssl.cfg.string(cfg, "website", "")
    if website == "" then website = cert.domain or "" end
    if website == "" then return nil, "website is required" end
    local id, err = website_id_from_target(cfg, website)
    if err then return nil, err end
    local _, deployErr = request(cfg, "POST", "/websites/" .. tostring(id) .. "/https", {
      websiteId = id,
      type = "manual",
      importType = "paste",
      certificate = cert.fullchain_pem or "",
      privateKey = cert.key_pem or "",
      enable = true,
      httpConfig = "HTTPToHTTPS",
    })
    if deployErr then return nil, deployErr end
    return true
  end
  return nil, "invalid deploy target: " .. target
end

function plugin.plan(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local target = lactssl.cfg.string(cfg, "target", "site")
  if target ~= "" and target ~= "site" then
    return { ok = true, field = "website", multiple = false, objects = {} }
  end
  local data, err = request(cfg, "POST", "/websites/search", {
    page = 1,
    pageSize = 1000,
    order = "null",
    orderBy = "created_at",
  })
  if err then return nil, err end
  local items = type(data) == "table" and data.items or {}
  local objects = {}
  for _, item in ipairs(items) do
    local domains = {}
    local primary = lactssl.util.trim(item.primaryDomain or "")
    if primary ~= "" then domains[#domains + 1] = primary end
    for alias in string.gmatch(item.alias or "", "[^,;%s]+") do
      alias = lactssl.util.trim(alias)
      if alias ~= "" then domains[#domains + 1] = alias end
    end
    local value = primary
    if value == "" and #domains > 0 then value = domains[1] end
    if value == "" and item.id then value = tostring(item.id) end
    if value ~= "" then
      local identifiers = nil
      if item.id then identifiers = { tostring(item.id) } end
      objects[#objects + 1] = {
        value = value,
        name = primary,
        domains = domains,
        identifiers = identifiers,
      }
    end
  end
  return { ok = true, field = "website", multiple = false, objects = objects }
end

return plugin
