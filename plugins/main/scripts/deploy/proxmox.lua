local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "Proxmox VE",
  version = "1.0.0",
  deployers = {
    {
      id = "proxmox",
      name = "Proxmox VE",
      fields = {
        { key = "host", label_key = "meta.field.host.label", type = "text", required = true, placeholder_key = "meta.field.host.placeholder" },
        { key = "port", label_key = "meta.field.service_port.label", type = "number", default = "8006" },
        { key = "username", label_key = "meta.field.username.label", type = "text", required = true },
        { key = "password", label_key = "meta.field.password.label", type = "password", secret = true, required = true },
        { key = "realm", label_key = "meta.field.proxmox_realm.label", type = "text", default = "pam", help_key = "meta.field.proxmox_realm.help" },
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
        { key = "nodes", label_key = "meta.field.proxmox_nodes.label", type = "text", required = true, help_key = "meta.field.proxmox_nodes.help" },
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

local function normalize_base(cfg)
  local host = lactssl.cfg.string(cfg, "host", "")
  if host == "" then return "" end
  if not string.find(host, "://", 1, true) then
    local port = lactssl.cfg.int(cfg, "port", 8006)
    host = "https://" .. lactssl.util.trim_right(host, "/") .. ":" .. tostring(port)
  end
  return host
end

local function request(cfg, method, path, form, headers)
  local response, err = lactssl.http.request({
    method = method,
    url = join_url(normalize_base(cfg), path),
    headers = headers,
    form = form,
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "proxmox returned HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
  end
  return response, nil
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local username = lactssl.cfg.string(cfg, "username", "")
  local password = lactssl.cfg.string(cfg, "password", "")
  if normalize_base(cfg) == "" or username == "" or password == "" then
    return nil, "proxmox host, username and password are required"
  end
  local realm = lactssl.cfg.string(cfg, "realm", "pam")
  if not string.find(username, "@", 1, true) then
    username = username .. "@" .. realm
  end
  local login, err = request(cfg, "POST", "/api2/json/access/ticket", {
    username = username,
    password = password,
  }, nil)
  if err then return nil, err end
  local loginData = lactssl.json.decode(login.body)
  local data = type(loginData) == "table" and loginData.data or nil
  if type(data) ~= "table" or not data.ticket or data.ticket == "" then
    return nil, "proxmox login failed"
  end

  local nodes = lactssl.cfg.list(cfg, "nodes")
  if #nodes == 0 then return nil, "proxmox nodes are required" end
  local cert = ctx.certificate or {}
  local errors = {}
  for _, node in ipairs(nodes) do
    local headers = {
      ["Cookie"] = "PVEAuthCookie=" .. data.ticket,
    }
    if data.CSRFPreventionToken and data.CSRFPreventionToken ~= "" then
      headers["CSRFPreventionToken"] = data.CSRFPreventionToken
    end
    local _, uploadErr = request(cfg, "POST",
      "/api2/json/nodes/" .. lactssl.encoding.url_path_escape(node) .. "/certificates/custom",
      {
        certificates = cert.fullchain_pem or "",
        key = cert.key_pem or "",
        force = "1",
        restart = "1",
      }, headers)
    if uploadErr then errors[#errors + 1] = node .. ": " .. uploadErr end
  end
  if #errors > 0 then
    return nil, "partial failed: " .. table.concat(errors, "; ")
  end
  return true
end

return plugin
