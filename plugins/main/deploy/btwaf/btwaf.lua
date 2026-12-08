-- lactssl-plugin-files: {"i18n.json":"b704b6ac6bc38ed36aaabc6d2ec5b0a589aae293cb0662c24cae36806d8f61f8","plugin.json":"741d6fd387428cdef3ceb2730e47e273aa733bcfa478aeabf21f448db2482449"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "btwaf",
  name = "BT-WAF",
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
            help_key = "meta.field.btwaf_sites.help",
            key = "sites",
            label = "",
            label_key = "meta.field.btwaf_sites.label",
            required = true,
            type = "text",
          },
        },
        fields = {
          {
            key = "url",
            label = "",
            label_key = "meta.field.url.label",
            placeholder_key = "meta.field.url.placeholder",
            required = true,
            type = "text",
          },
          {
            help_key = "meta.field.btwaf_api_key.help",
            key = "api_key",
            label = "",
            label_key = "meta.field.api_key.label",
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
        id = "btwaf",
        name = "BT-WAF",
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

local function btwaf_request(cfg, path, payload)
  local apiKey = lactssl.cfg.string(cfg, "api_key", "")
  local timestamp = tostring(lactssl.time.now())
  local token = lactssl.crypto.md5(timestamp .. lactssl.crypto.md5(apiKey))
  local response, err = lactssl.http.request({
    method = "POST",
    url = join_url(lactssl.cfg.string(cfg, "url", ""), path),
    headers = {
      ["waf_request_time"] = timestamp,
      ["waf_request_token"] = token,
    },
    json = payload,
    timeout_ms = 30000,
    skip_verify = lactssl.cfg.bool(cfg, "skip_verify"),
  })
  if err then return nil, err end
  local result = lactssl.json.decode(response.body)
  if type(result) ~= "table" then
    return nil, "btwaf returned invalid JSON"
  end
  if not response.ok or result.code == nil or result.code ~= 0 then
    local message = result.msg
    if not message or message == "" then
      message = "HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
    end
    return nil, "btwaf error: " .. tostring(message)
  end
  return result.res, nil
end

local function deploy_site(cfg, siteName, cert)
  local data, err = btwaf_request(cfg, "/api/wafmastersite/get_site_list", {
    p = 1,
    p_size = 100,
    site_name = siteName,
  })
  if err then return err end
  local list = type(data) == "table" and data.list or {}
  local siteID = nil
  for _, item in ipairs(list) do
    if item.site_name == siteName then
      siteID = item.site_id
      break
    end
  end
  if not siteID then
    return "site not found: " .. siteName
  end
  local _, modifyErr = btwaf_request(cfg, "/api/wafmastersite/modify_site", {
    site_id = siteID,
    types = "openCert",
    server = {
      listen_ssl_port = { "443" },
      ssl = {
        full_chain = cert.fullchain_pem or "",
        private_key = cert.key_pem or "",
        is_ssl = 1,
      },
    },
  })
  return modifyErr
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  if lactssl.cfg.string(cfg, "url", "") == "" then
    return nil, "btwaf url is required"
  end
  if lactssl.cfg.string(cfg, "api_key", "") == "" then
    return nil, "btwaf api_key is required"
  end
  local sites = lactssl.cfg.list(cfg, "sites")
  if #sites == 0 then return nil, "btwaf sites are required" end
  local errors = {}
  for _, site in ipairs(sites) do
    local err = deploy_site(cfg, site, ctx.certificate or {})
    if err then errors[#errors + 1] = site .. ": " .. err end
  end
  if #errors > 0 then
    return nil, "partial failed: " .. table.concat(errors, "; ")
  end
  return true
end

return plugin
