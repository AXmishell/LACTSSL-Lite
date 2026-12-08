-- lactssl-plugin-files: {"i18n.json":"fc6635915b61fce6dd3726c7610e445e5befc499776ebb698abe2c7527e09270","icon.svg":"bdf7f4998f3dbf5ffaad82011db406e707473c1e856f4f1c6c191d7ff92a9805","plugin.json":"9384d022b16295954c4f6c0c73908b7c0317d3f7778dff7b27c48d286caab910"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "baota",
  name = "BT Panel",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "deployer", version = "1", methods = { "deploy" } },
    { name = "verify.read", version = "1", methods = { "verify" } },
    { name = "planner", version = "1", methods = { "plan" } },
    { name = "options", version = "1", methods = { "options" } },
    { name = "challenger", version = "1", methods = { "challenge" } },
    { name = "sm2.deploy", version = "1" },
  },
  permissions = { "crypto:sm2", "network:http", "network:https", "network:private" },
  metadata = {
    deployers = {
      {
        object_rules = {
          {
            field = "sites",
            multiple = true,
            fallback = true,
            kind = "site",
            show_if = { key = "target", value = "site" },
          },
          {
            field = "sites",
            multiple = true,
            fallback = false,
            kind = "site",
            show_if = { key = "target", value = "docker" },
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
              {
                label = "",
                label_key = "meta.field.deploy_target.option.docker",
                value = "docker",
              },
            },
            type = "select",
          },
          {
            help_key = "meta.field.baota_deploy_sites.help",
            key = "sites",
            label = "",
            label_key = "meta.field.sites.label",
            multiple = true,
            options_source = "baota_sites",
            show_if = {
              key = "target",
              values = {
                "site",
                "docker",
              },
            },
            type = "text",
          },
          {
            key = "sm2_sign_cert_path",
            label = "",
            label_key = "meta.field.sm2_sign_cert_path.label",
            type = "text",
          },
          {
            key = "sm2_sign_key_path",
            label = "",
            label_key = "meta.field.sm2_sign_key_path.label",
            type = "text",
          },
          {
            key = "sm2_enc_cert_path",
            label = "",
            label_key = "meta.field.sm2_enc_cert_path.label",
            type = "text",
          },
          {
            key = "sm2_enc_key_path",
            label = "",
            label_key = "meta.field.sm2_enc_key_path.label",
            type = "text",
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
            help_key = "meta.field.panel_api_secret.help",
            key = "api_secret",
            label = "",
            label_key = "meta.field.panel_api_secret.label",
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
        id = "baota",
        name = "BT Panel",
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

-- 在 SM2 双证书部署时写入签名/加密证书与私钥；函数体在文件后部赋值。
local deploy_sm2_files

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
    -- 官方文档要求 action 放在表单体中；同时保留 query 以兼容旧版面板。
    data.action = action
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

-- 宝塔站点域名可能带端口（例如 example.com:443）；证书只需要主机部分。
-- 方括号形式（[::1]:443）与未加方括号的 IPv6 字面量保持原样，避免误截断。
local function strip_domain_port(value)
  local domain = lactssl.util.trim(tostring(value or ""))
  if domain == "" then return "" end
  if string.sub(domain, 1, 1) == "[" then
    local close = string.find(domain, "]", 1, true)
    if close then return string.sub(domain, 1, close) end
    return domain
  end
  local host, port = string.match(domain, "^(.+):(%d+)$")
  if host and host ~= "" and not string.find(host, ":", 1, true) then
    return host
  end
  return domain
end

-- 一次读取全量域名并按站点 id（pid）分组，避免逐个站点请求造成 N+1。
-- list=true 时宝塔直接返回数组；部分版本/网关会包一层 {data: [...]}。
local function domain_index(cfg)
  local body, err = request_raw(cfg, "/data?action=getData&table=domain", "", { list = "true" })
  if err then return nil, err end
  local decoded = lactssl.json.decode(body)
  if type(decoded) ~= "table" then return nil, "invalid domain list response" end
  if decoded.status == false then
    return nil, "bt panel error: " .. tostring(decoded.msg or body)
  end
  local rows = decoded
  if type(decoded.data) == "table" then rows = decoded.data end
  if type(rows) == "table" and type(rows.data) == "table" then rows = rows.data end
  local index = {}
  for _, row in ipairs(rows) do
    if type(row) == "table" and row.pid ~= nil then
      local domain = strip_domain_port(row.name)
      if domain ~= "" then
        local key = tostring(row.pid)
        local list = index[key]
        if not list then
          list = {}
          index[key] = list
        end
        list[#list + 1] = domain
      end
    end
  end
  return index, nil
end

-- 兼容少数版本直接把域名放进站点记录的 domain/domains 字段（字符串或数组）。
-- 注意：sites 接口的 domain 字段是“绑定域名数量”整数，必须忽略数字类型。
local function site_domains(item)
  local out = {}
  local raw = item.domain
  if type(raw) ~= "string" and type(raw) ~= "table" then raw = item.domains end
  if type(raw) == "table" then
    for _, value in ipairs(raw) do
      if type(value) == "table" then value = value.name end
      local domain = strip_domain_port(value)
      if domain ~= "" then out[#out + 1] = domain end
    end
  elseif type(raw) == "string" then
    for value in string.gmatch(raw, "[^,;%s]+") do
      local domain = strip_domain_port(value)
      if domain ~= "" then out[#out + 1] = domain end
    end
  end
  return out
end

-- Docker 站点的绑定域名不在站点记录里，需要按站点 id 调用 get_domain_list。
-- 单个站点没有域名时面板会返回 status=false，这里吞掉错误返回空数组，
-- 避免一个无域名站点导致整个 plan 失败。
local function docker_site_domains(cfg, id, name)
  local body, err = request_raw(cfg, "/mod/docker/com/get_domain_list", "", {
    id = tostring(id or ""),
    site_name = tostring(name or ""),
  })
  if err then return {} end
  local decoded = lactssl.json.decode(body)
  if type(decoded) ~= "table" then return {} end
  if decoded.status == false then return {} end
  local data = decoded.data
  if type(data) ~= "table" then return {} end
  -- 正常为 {domain_list: [...]}，部分版本/网关会直接返回数组。
  local rows = data.domain_list
  if type(rows) ~= "table" then rows = data end
  local out = {}
  for _, row in ipairs(rows) do
    local value = row
    if type(row) == "table" then value = row.name end
    local domain = strip_domain_port(value)
    if domain ~= "" then out[#out + 1] = domain end
  end
  return out
end

local function list_sites(cfg, target, query, with_domains)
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
  local domains_by_site
  if with_domains and target ~= "docker" then
    domains_by_site, err = domain_index(cfg)
    if err then return nil, err end
  end
  -- Docker 站点逐个读取域名；动态搜索（with_domains=false）不会触发这些请求。
  local docker_domains = with_domains and target == "docker"
  local sites, seen = {}, {}
  for _, item in ipairs(data) do
    local name, site_path, id, domains
    if type(item) == "string" then
      name = item
    elseif type(item) == "table" then
      name = item.name or item.site_name or item.siteName or item.site
      name = lactssl.util.trim(name or "")
      site_path = lactssl.util.trim(tostring(item.path or ""))
      id = item.id
      domains = site_domains(item)
      if docker_domains and id ~= nil then
        local mapped = docker_site_domains(cfg, id, name)
        if type(mapped) == "table" and #mapped > 0 then domains = mapped end
      end
      if domains_by_site and id ~= nil then
        local mapped = domains_by_site[tostring(id)]
        if type(mapped) == "table" and #mapped > 0 then domains = mapped end
      end
    end
    name = lactssl.util.trim(name or "")
    if name ~= "" and not seen[name] then
      seen[name] = true
      sites[#sites + 1] = {
        name = name,
        path = site_path or "",
        id = id,
        domains = domains or {},
      }
    end
  end
  return sites, nil
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local target = lactssl.cfg.string(cfg, "target", "site")
  if target == "" then target = "site" end
  local cert = ctx.certificate or {}
  if target == "site" then
    local ok, err = deploy_site(cfg, cert)
    if err then return nil, err end
    local sm2_err = deploy_sm2_files(cfg, cert)
    if sm2_err then return nil, sm2_err end
    return ok
  elseif type(cert.sm2) == "table" then
    return nil, "SM2 dual certificates are only supported for the site target"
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
  local sites, err = list_sites(cfg, target, ctx.query or "", false)
  if err then return nil, err end
  local options = {}
  for _, site in ipairs(sites) do
    options[#options + 1] = { label = site.name, value = site.name }
  end
  return options, nil
end

function plugin.plan(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local target = lactssl.cfg.string(cfg, "target", "site")
  if target == "" then target = "site" end
  if target == "panel" then return { ok = true, field = "sites", multiple = true, objects = {} } end
  local sites, err = list_sites(cfg, target, "", true)
  if err then return nil, err end
  local objects = {}
  for _, site in ipairs(sites) do
    -- 没有读取到域名时保留空数组，由 Go 侧决定是否用站点值兜底；
    -- 这里不能用站点名称填充，否则项目型站点会把项目名当成域名申请证书。
    local domains = site.domains
    if type(domains) ~= "table" then domains = {} end
    local identifiers = nil
    if site.id ~= nil and tostring(site.id) ~= "" then identifiers = { tostring(site.id) } end
    objects[#objects + 1] = {
      value = site.name,
      name = site.name,
      domains = domains,
      identifiers = identifiers,
      webroot = site.path or "",
    }
  end
  return { ok = true, field = "sites", multiple = true, objects = objects }
end

local function panel_status_ok(result)
  if type(result) ~= "table" then return false end
  -- 新版面板的 /data?action=getData 成功时只返回数据列表，不带 status 字段；
  -- 缺少 status 视为成功，其余情况仍按原来的 true/1 判断，避免放宽失败判定。
  if result.status == nil then return true end
  return result.status == true or result.status == 1
end

local function join_path(base, part)
  base = lactssl.util.trim(tostring(base or ""))
  part = lactssl.util.trim(tostring(part or ""))
  if base == "" then base = "/" end
  if part == "" then part = "/" end
  if base ~= "/" then base = string.gsub(base, "/+$", "") end
  part = string.gsub(part, "^/+", "")
  if base == "/" then
    if part == "" then return "/" end
    return "/" .. part
  end
  if part == "" then return base end
  return base .. "/" .. part
end

local function valid_token(token)
  if type(token) ~= "string" then return false end
  if #token < 1 or #token > 128 then return false end
  return string.match(token, "^[%w_%-]+$") ~= nil
end

local function error_means_exists(err)
  if type(err) ~= "string" then return false end
  local text = string.lower(err)
  if string.find(text, "exist", 1, true) then return true end
  if string.find(err, "已存在", 1, true) then return true end
  if string.find(err, "已经存在", 1, true) then return true end
  return false
end

local function error_means_missing(err)
  if type(err) ~= "string" then return false end
  local text = string.lower(err)
  if string.find(text, "not exist", 1, true) then return true end
  if string.find(text, "no such file", 1, true) then return true end
  if string.find(err, "不存在", 1, true) then return true end
  return false
end

local function panel_call(cfg, api_path, action, data)
  local body, err = request_raw(cfg, api_path, action, data)
  if err then return nil, err end
  local result = lactssl.json.decode(body)
  if type(result) ~= "table" then
    return nil, "bt panel returned invalid JSON: " .. tostring(body)
  end
  if not panel_status_ok(result) then
    local message = result.msg
    if message == nil or message == "" then message = tostring(body) end
    return nil, "bt panel error: " .. tostring(message)
  end
  return result, nil
end

local function find_site(cfg, site_name)
  local body, err = request_raw(cfg, "/data?action=getData&table=sites", "", {
    p = "1",
    limit = "1000",
    type = "-1",
    order = "id desc",
  })
  if err then return nil, err end
  local envelope = lactssl.json.decode(body)
  if type(envelope) ~= "table" then return nil, "invalid site list response" end
  if not panel_status_ok(envelope) then
    return nil, "bt panel error: " .. tostring(envelope.msg or body)
  end
  local rows = envelope.data
  if type(rows) == "table" and type(rows.data) == "table" then rows = rows.data end
  if type(rows) == "table" then
    for _, item in ipairs(rows) do
      if type(item) == "table" then
        local name = lactssl.util.trim(tostring(item.name or item.site_name or item.siteName or ""))
        local id = tostring(item.id or "")
        if name == site_name or (name == "" and id ~= "" and id == site_name) then
          local site_path = lactssl.util.trim(tostring(item.path or ""))
          if site_path == "" then
            return nil, "site root path is empty: " .. site_name
          end
          return { id = item.id, name = name, path = site_path }, nil
        end
      end
    end
  end
  return nil, "site not found: " .. site_name
end

local function ensure_dir(cfg, dir)
  local _, err = panel_call(cfg, "/files", "CreateDir", { path = dir })
  if err and not error_means_exists(err) then return err end
  return nil
end

local function ensure_file(cfg, file_path)
  local _, err = panel_call(cfg, "/files", "CreateFile", { path = file_path })
  if err and not error_means_exists(err) then return err end
  return nil
end

-- 宝塔站点证书默认目录；SM2 路径未显式配置时写入该目录。
-- 站点名称来自面板 plan，必须拒绝路径分隔符，避免拼出证书目录之外。
local function default_sm2_paths(site_name)
  local name = lactssl.util.trim(tostring(site_name or ""))
  if name == "" then return nil end
  if string.find(name, "/", 1, true) or string.find(name, "\\", 1, true) or string.find(name, "..", 1, true) then
    return nil
  end
  local dir = "/www/server/panel/vhost/cert/" .. name
  return {
    dir .. "/sm2_sign.pem",
    dir .. "/sm2_sign.key",
    dir .. "/sm2_enc.pem",
    dir .. "/sm2_enc.key",
  }
end

local function write_sm2_files(cfg, paths, sm2)
  local files = {
    { path = paths[1], data = sm2.sign_fullchain_pem or sm2.sign_cert_pem or "" },
    { path = paths[2], data = sm2.sign_key_pem or "" },
    { path = paths[3], data = sm2.enc_fullchain_pem or sm2.enc_cert_pem or "" },
    { path = paths[4], data = sm2.enc_key_pem or "" },
  }
  for _, file in ipairs(files) do
    file.path = lactssl.util.trim(tostring(file.path or ""))
    if file.path == "" then
      return "SM2 certificate paths are required when deploying an SM2 bundle"
    end
    if string.find(file.path, "..", 1, true) then
      return "invalid SM2 certificate path"
    end
    if lactssl.util.trim(tostring(file.data or "")) == "" then
      return "SM2 certificate or key content is empty"
    end
  end
  for _, file in ipairs(files) do
    local dir = string.match(file.path, "^(.*)/[^/]+$")
    if dir and dir ~= "" then
      local dir_err = ensure_dir(cfg, dir)
      if dir_err then return dir_err end
    end
    local file_err = ensure_file(cfg, file.path)
    if file_err then return file_err end
    local _, save_err = panel_call(cfg, "/files", "SaveFileBody", {
      path = file.path,
      data = file.data,
      encoding = "utf-8",
    })
    if save_err then return save_err end
  end
  return nil
end

deploy_sm2_files = function(cfg, cert)
  local sm2 = cert.sm2
  if type(sm2) ~= "table" then return nil end
  local configured = {
    lactssl.cfg.string(cfg, "sm2_sign_cert_path", ""),
    lactssl.cfg.string(cfg, "sm2_sign_key_path", ""),
    lactssl.cfg.string(cfg, "sm2_enc_cert_path", ""),
    lactssl.cfg.string(cfg, "sm2_enc_key_path", ""),
  }
  local set_count = 0
  for _, value in ipairs(configured) do
    if lactssl.util.trim(tostring(value or "")) ~= "" then
      set_count = set_count + 1
    end
  end
  -- 显式配置优先；只要填写了任意一项，就要求四项齐全，避免部分覆盖。
  if set_count > 0 then
    return write_sm2_files(cfg, configured, sm2)
  end
  local sites = lactssl.cfg.list(cfg, "sites")
  if #sites == 0 then
    return "SM2 certificate paths are required when deploying an SM2 bundle"
  end
  for _, site in ipairs(sites) do
    local paths = default_sm2_paths(site)
    if not paths then
      return "invalid SM2 certificate path"
    end
    local err = write_sm2_files(cfg, paths, sm2)
    if err then return err end
  end
  return nil
end

function plugin.challenge(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local action = lactssl.util.trim(tostring(ctx.action or ""))
  local token = tostring(ctx.token or "")
  local site_name = lactssl.util.trim(tostring(ctx.site or ""))
  if site_name == "" then
    return nil, "site is required"
  end
  local site, err = find_site(cfg, site_name)
  if err then return nil, err end

  local run_path = "/"
  local run_body, run_err = request_raw(cfg, "/site", "GetSiteRunPath", { id = tostring(site.id) })
  if run_err then return nil, run_err end
  local run_result = lactssl.json.decode(run_body)
  -- GetSiteRunPath 的响应没有 status 字段，只返回 {runPath, dirs}；
  -- 失败时 request_raw 已经返回错误，这里直接读取运行目录即可。
  if type(run_result) == "table" then
    local value = run_result.runPath or run_result.run_path
    if type(run_result.data) == "table" then
      value = value or run_result.data.runPath or run_result.data.run_path
    end
    if type(value) == "string" and lactssl.util.trim(value) ~= "" then
      run_path = value
    end
  end
  -- runPath 来自面板，但仍拒绝任何 .. 片段，避免拼接出站点根目录之外。
  if string.find(tostring(site.path), "..", 1, true) or string.find(tostring(run_path), "..", 1, true) then
    return nil, "invalid site path"
  end

  local docroot = join_path(site.path, run_path)

  -- 零信 ZoTrus 会返回 token_path（如 .well-known/pki-validation/xxx.txt），
  -- 标准 ACME 仍使用 .well-known/acme-challenge/<token>。
  local token_path = lactssl.util.trim(tostring(ctx.token_path or ""))
  local rel_path
  if token_path ~= "" then
    rel_path = string.gsub(token_path, "^/+", "")
    if string.find(rel_path, "..", 1, true) or string.find(rel_path, "\\", 1, true) then
      return nil, "invalid challenge path"
    end
    if string.sub(rel_path, 1, 11) == "well-known/" then rel_path = "." .. rel_path end
    if not string.match(rel_path, "^%.well%-known/") then
      return nil, "challenge path must be under .well-known"
    end
    if #rel_path > 512 then return nil, "challenge path too long" end
  else
    -- 没有 token_path 时 token 会拼进验证文件路径，必须限制为安全的文件名。
    if not valid_token(token) then
      return nil, "invalid challenge token"
    end
    rel_path = ".well-known/acme-challenge/" .. token
  end
  local token_file = join_path(docroot, rel_path)

  if action == "cleanup" then
    local _, cleanup_err = panel_call(cfg, "/files", "DeleteFile", { path = token_file })
    if cleanup_err and not error_means_missing(cleanup_err) then
      return nil, cleanup_err
    end
    return { ok = true, path = token_file }
  end

  if action ~= "present" then
    return nil, "invalid challenge action: " .. action
  end
  local key_auth = tostring(ctx.key_auth or "")
  if lactssl.util.trim(key_auth) == "" then
    return nil, "key_auth is required"
  end

  local rel_dir = string.match(rel_path, "^(.*)/[^/]+$")
  if rel_dir and rel_dir ~= "" then
    local current = docroot
    for part in string.gmatch(rel_dir, "[^/]+") do
      current = join_path(current, part)
      local dir_err = ensure_dir(cfg, current)
      if dir_err then return nil, dir_err end
    end
  end
  local file_err = ensure_file(cfg, token_file)
  if file_err then return nil, file_err end

  local _, save_err = panel_call(cfg, "/files", "SaveFileBody", {
    path = token_file,
    data = key_auth,
    encoding = "utf-8",
  })
  if save_err then return nil, save_err end

  local result, read_err = panel_call(cfg, "/files", "GetFileBody", { path = token_file })
  if read_err then return nil, read_err end
  local content = result.data
  if type(content) == "table" then content = content.data or content.body end
  -- 宝塔不同版本可能把内容放在 data/body 或直接省略；只有明确读到
  -- 字符串且不一致时才判定失败，避免因响应结构差异阻断签发。
  if type(content) == "string" and lactssl.util.trim(content) ~= lactssl.util.trim(key_auth) then
    return nil, "challenge file verification failed"
  end
  return { ok = true, path = token_file }
end

-- plugin.verify 只做凭据级只读探测：确认面板地址可达、接口密钥有效。
-- 读取一条站点记录即可验证签名鉴权，不读取或修改任何站点配置。
function plugin.verify(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  if base_url(cfg) == "" then
    return {
      ok = false,
      checks = { { key = "config", status = "failed", message = "panel_url is required" } },
    }
  end
  if lactssl.util.trim(lactssl.cfg.string(cfg, "api_secret", "")) == "" then
    return {
      ok = false,
      checks = { { key = "config", status = "failed", message = "api_secret is required" } },
    }
  end
  local _, err = panel_call(cfg, "/data?action=getData&table=sites", "", {
    p = "1",
    limit = "1",
    type = "-1",
    order = "id desc",
  })
  if err then
    return {
      ok = false,
      checks = { { key = "auth", status = "failed", message = err } },
    }
  end
  return { ok = true, checks = { { key = "auth", status = "ok" } } }
end

return plugin
