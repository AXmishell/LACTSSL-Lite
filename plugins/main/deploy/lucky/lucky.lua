-- lactssl-plugin-files: {"i18n.json":"11e035e46588637a50e208ae3dbdae9ef87db91b8f95626b06c882aa6fa13123","plugin.json":"27e18beca0c77ddba870269fc262fb31fd4a1f44678dfeb2c71dc00112341514"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "lucky",
  name = "Lucky",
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
            help_key = "meta.field.lucky_cert_keys.help",
            key = "cert_keys",
            label = "",
            label_key = "meta.field.lucky_cert_keys.label",
            type = "text",
          },
        },
        fields = {
          {
            help_key = "meta.field.lucky_url.help",
            key = "url",
            label = "",
            label_key = "meta.field.lucky_url.label",
            placeholder_key = "meta.field.lucky_url.placeholder",
            required = true,
            type = "text",
          },
          {
            help_key = "meta.field.lucky_safe_path.help",
            key = "safe_path",
            label = "",
            label_key = "meta.field.lucky_safe_path.label",
            type = "text",
          },
          {
            help_key = "meta.field.lucky_open_token.help",
            key = "open_token",
            label = "",
            label_key = "meta.field.lucky_open_token.label",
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
        id = "lucky",
        name = "Lucky",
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

local function certs_info_domains(item)
  local info = item.CertsInfo
  if type(info) ~= "table" then return {} end
  if type(info.Domains) == "table" then return info.Domains end
  local out = {}
  for _, entry in ipairs(info) do
    if type(entry) == "table" and type(entry.Domains) == "table" then
      for _, value in ipairs(entry.Domains) do out[#out + 1] = value end
    end
  end
  return out
end

local function lucky_request(cfg, method, path, payload)
  local base = lactssl.cfg.string(cfg, "url", "")
  if base == "" then return nil, "lucky url is required" end
  local safePath = lactssl.cfg.string(cfg, "safe_path", "")
  if safePath ~= "" then base = join_url(base, safePath) end
  local endpoint = join_url(base, path)
  local headers = { ["openToken"] = lactssl.cfg.string(cfg, "open_token", "") }
  local request = {
    method = method,
    url = endpoint,
    headers = headers,
    query = { _ = tostring(lactssl.time.now_milli()) },
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
  }
  if payload ~= nil then request.json = payload end
  local response, err = lactssl.http.request(request)
  if err then return nil, err end
  local result = lactssl.json.decode(response.body)
  if type(result) ~= "table" then
    return nil, "lucky returned invalid JSON"
  end
  if not response.ok or result.ret == nil or result.ret ~= 0 then
    local message = result.msg
    if not message or message == "" then
      message = "HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
    end
    return nil, "lucky error: " .. tostring(message)
  end
  return result, nil
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  if lactssl.cfg.string(cfg, "open_token", "") == "" then
    return nil, "lucky open_token is required"
  end
  local cert = ctx.certificate or {}
  local listResult, err = lucky_request(cfg, "GET", "/api/ssl", nil)
  if err then return nil, err end
  local list = listResult.list or {}

  local keys = lactssl.cfg.list(cfg, "cert_keys")
  if #keys == 0 then
    local domains = cert_domains(cert)
    for _, item in ipairs(list) do
      local itemDomains = certs_info_domains(item)
      for _, left in ipairs(domains) do
        local matched = false
        for _, right in ipairs(itemDomains) do
          if domain_match(left, right) then
            matched = true
            break
          end
        end
        if matched then
          keys[#keys + 1] = item.Key
          break
        end
      end
    end
  end
  if #keys == 0 then return nil, "lucky certificate not found" end

  local byKey = {}
  for _, item in ipairs(list) do byKey[item.Key] = item end
  local errors = {}
  for _, key in ipairs(keys) do
    local item = byKey[key]
    if not item then
      errors[#errors + 1] = key .. ": certificate key not found"
    else
      local _, updateErr = lucky_request(cfg, "PUT", "/api/ssl", {
        AddFrom = "file",
        CertBase64 = lactssl.encoding.base64_encode(cert.fullchain_pem or ""),
        Enable = true,
        Key = key,
        MappingChangeScript = "",
        MappingPath = "",
        MappingToPath = false,
        KeyBase64 = lactssl.encoding.base64_encode(cert.key_pem or ""),
        IssuerCertificate = "",
        ExtParams = lactssl.json.object({}),
        Remark = item.Remark or "",
      })
      if updateErr then errors[#errors + 1] = key .. ": " .. updateErr end
    end
  end
  if #errors > 0 then
    return nil, "partial failed: " .. table.concat(errors, "; ")
  end
  return true
end

return plugin
