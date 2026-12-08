-- lactssl-plugin-files: {"i18n.json":"43fb0699e67cc19e5008b9a9e1507bb4c7b5a66ce5603ce0d9de848ab0a7169c","plugin.json":"e3694eba334ac5c6c23338d69f98601d0181781e3e7e383f81480b153930b9f3"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "safeline",
  name = "SafeLine",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "deployer", version = "1", methods = { "deploy" } },
  },
  permissions = { "network:http", "network:https", "network:private" },
  metadata = {
    deployers = {
      {
        object_rules = {
          {
            singleton = true,
            kind = "panel",
            show_if = { key = "target", value = "panel" },
          },
          {
            singleton = true,
            kind = "panel",
            show_if = { key = "target", value = "portal" },
          },
        },
        deploy_fields = {
          {
            default = "waf",
            help_key = "meta.field.deploy_target.help",
            key = "target",
            label = "",
            label_key = "meta.field.deploy_target.label",
            options = {
              {
                label = "",
                label_key = "meta.field.deploy_target.option.waf",
                value = "waf",
              },
              {
                label = "",
                label_key = "meta.field.deploy_target.option.panel",
                value = "panel",
              },
              {
                label = "",
                label_key = "meta.field.deploy_target.option.portal",
                value = "portal",
              },
            },
            type = "select",
          },
          {
            help_key = "meta.field.cert_ids.help",
            key = "cert_ids",
            label = "",
            label_key = "meta.field.cert_ids.label",
            show_if = {
              key = "target",
              value = "waf",
            },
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
            help_key = "meta.field.panel_api_token.help",
            key = "api_token",
            label = "",
            label_key = "meta.field.panel_api_token.label",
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
        id = "safeline",
        name = "SafeLine",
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

local function request(cfg, method, path, payload)
  local base = base_url(cfg)
  local token = lactssl.cfg.string(cfg, "api_token", "")
  if base == "" then return nil, "panel_url is required" end
  if token == "" then return nil, "api_token is required" end
  local req = {
    method = method,
    url = base .. path,
    headers = { ["X-SLCE-API-TOKEN"] = token },
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
  }
  if payload ~= nil then req.json = payload end
  local response, err = lactssl.http.request(req)
  if err then return nil, err end
  local result = lactssl.json.decode(response.body)
  if type(result) ~= "table" then
    return nil, "safeline returned invalid JSON"
  end
  local ok = false
  if string.find(response.body, '"err"', 1, true) then
    ok = result.err == nil or result.err == false or result.err == 0 or result.err == ""
  end
  if not response.ok or not ok then
    if result.msg and result.msg ~= "" then
      return nil, "safeline error: " .. tostring(result.msg)
    end
    return nil, "safeline returned HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
  end
  return result.data, nil
end

local function cert_domains(cert)
  local out = {}
  for _, value in ipairs(cert.domains or {}) do out[#out + 1] = value end
  if #out == 0 and cert.domain and cert.domain ~= "" then out[1] = cert.domain end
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

local function matches(cert, domains)
  for _, left in ipairs(cert_domains(cert)) do
    for _, right in ipairs(domains) do
      if domain_match(left, right) then return true end
    end
  end
  return false
end

local function cert_payload(cert, id)
  local payload = {
    manual = { crt = cert.fullchain_pem or "", key = cert.key_pem or "" },
    type = 2,
  }
  if id and tonumber(id) and tonumber(id) > 0 then payload.id = tonumber(id) end
  return payload
end

local function list_cert_nodes(cfg)
  local data, err = request(cfg, "GET", "/api/open/cert", nil)
  if err then return nil, err end
  if type(data) ~= "table" then return {}, nil end
  return data.nodes or {}, nil
end

local function deploy_waf(cfg, cert)
  local domains = cert_domains(cert)
  local targets = {}
  local rawIDs = lactssl.cfg.list(cfg, "cert_ids")
  if #rawIDs > 0 then
    for _, raw in ipairs(rawIDs) do
      local id = tonumber(raw)
      if not id or id <= 0 then return nil, "invalid safeline cert id: " .. raw end
      targets[#targets + 1] = id
    end
  else
    local nodes, err = list_cert_nodes(cfg)
    if err then return nil, err end
    for _, node in ipairs(nodes) do
      if matches(node, domains) then targets[#targets + 1] = node.id end
    end
  end
  if #targets == 0 then
    return request(cfg, "POST", "/api/open/cert", cert_payload(cert, nil))
  end
  local errors = {}
  for _, id in ipairs(targets) do
    local _, err = request(cfg, "POST", "/api/open/cert", cert_payload(cert, id))
    if err then errors[#errors + 1] = tostring(id) .. ": " .. err end
  end
  if #errors > 0 then return nil, "partial failed: " .. table.concat(errors, "; ") end
  return true
end

local function upload_cert(cfg, cert, id)
  local data, err = request(cfg, "POST", "/api/open/cert", cert_payload(cert, id))
  if err then return nil, err end
  local certID = tonumber(data)
  if not certID or certID <= 0 then return nil, "safeline did not return a certificate id" end
  return certID, nil
end

local function deploy_panel(cfg, cert)
  local certID, err = upload_cert(cfg, cert, nil)
  if err then return nil, err end
  return request(cfg, "PUT", "/api/open/system", { cert_id = certID })
end

local function deploy_portal(cfg, cert)
  local data, err = request(cfg, "GET", "/api/open/portal", nil)
  if err then return nil, err end
  local certID = 0
  if type(data) == "table" and tonumber(data.cert_id) then certID = tonumber(data.cert_id) end
  local uploaded, uploadErr = upload_cert(cfg, cert, certID)
  if uploadErr then return nil, uploadErr end
  return uploaded, nil
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local target = lactssl.cfg.string(cfg, "target", "waf")
  if target == "" then target = "waf" end
  local cert = ctx.certificate or {}
  if target == "waf" then return deploy_waf(cfg, cert) end
  if target == "panel" then return deploy_panel(cfg, cert) end
  if target == "portal" then return deploy_portal(cfg, cert) end
  return nil, "invalid deploy target: " .. target
end

return plugin
