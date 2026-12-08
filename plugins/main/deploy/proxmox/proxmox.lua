-- lactssl-plugin-files: {"i18n.json":"9306361da2fec9d222e3edbafb4979762aabedc4e6dc9ef7088398a3be465d9e","plugin.json":"4f7a05d18e7df05b8c7601010ebacd01011294bda2c05515156dc4fffe3d4666"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "proxmox",
  name = "Proxmox VE",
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
            help_key = "meta.field.proxmox_nodes.help",
            key = "nodes",
            label = "",
            label_key = "meta.field.proxmox_nodes.label",
            required = true,
            type = "text",
          },
        },
        fields = {
          {
            key = "host",
            label = "",
            label_key = "meta.field.host.label",
            placeholder_key = "meta.field.host.placeholder",
            required = true,
            type = "text",
          },
          {
            default = "8006",
            key = "port",
            label = "",
            label_key = "meta.field.service_port.label",
            type = "number",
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
            default = "pam",
            help_key = "meta.field.proxmox_realm.help",
            key = "realm",
            label = "",
            label_key = "meta.field.proxmox_realm.label",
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
        id = "proxmox",
        name = "Proxmox VE",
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
