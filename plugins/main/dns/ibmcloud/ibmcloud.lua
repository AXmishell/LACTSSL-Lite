-- lactssl-plugin-files: {"i18n.json":"663cda4421cb2a8be657fbba04b5aaefacf152f48cc664726c82935da000e06a","plugin.json":"5474d89212b3eba9d0916b12f250d091895d0c71f1df7850b147214bd6cb0aaf"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "ibmcloud",
  name = "IBM Cloud (SoftLayer)",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "dns.provider", version = "1", methods = { "present", "cleanup" } },
    { name = "dns.records", version = "1", methods = { "present", "cleanup" } },
  },
  permissions = { "dns:write", "network:http", "network:https", "network:private" },
  metadata = {
    providers = {
      {
        fields = {
          {
            key = "softlayer_username",
            label = "",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "softlayer_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "ibmcloud",
        name = "IBM Cloud (SoftLayer)",
      },
    },
  },
}

local base_url = "https://api.softlayer.com/rest/v3.1"
local ttl = 120

local function unfqdn(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(text, 300)
end

local function check_credentials(ctx)
  local config = ctx.config or {}
  if lactssl.cfg.string(config, "softlayer_username", "") == "" then
    return nil, "ibmcloud username is required"
  end
  if lactssl.cfg.string(config, "softlayer_api_key", "") == "" then
    return nil, "ibmcloud API key is required"
  end
  return true
end

local function api_request(ctx, method, path, payload)
  local config = ctx.config or {}
  local username = lactssl.cfg.string(config, "softlayer_username", "")
  local api_key = lactssl.cfg.string(config, "softlayer_api_key", "")
  if username == "" or api_key == "" then
    return nil, "ibmcloud credentials missing"
  end

  local options = {
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = lactssl.util.basic_auth(username, api_key),
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then
    options.headers["Content-Type"] = "application/json"
    options.json = payload
  end
  return lactssl.http.request(options)
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "ibmcloud " .. action .. " returned invalid JSON"
  end
  return data
end

local function get_domain_by_name(ctx, name)
  local response, err = api_request(ctx, "GET",
    "/SoftLayer_Dns_Domain/getByDomainName/"
      .. lactssl.encoding.url_path_escape(name), nil)
  if err then return nil, err end
  if response.status == 404 then return {} end
  if not response.ok then
    return nil, "ibmcloud get domain failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "get domain")
  if decodeErr then return nil, decodeErr end
  if type(data) ~= "table" then return {} end
  return data
end

local function get_domain_id(ctx, name)
  local domains, err = get_domain_by_name(ctx, name)
  if not domains then return nil, err end

  for _, domain in ipairs(domains) do
    if domain.id ~= nil and lower(tostring(domain.name or "")) == lower(name) then
      return tostring(domain.id)
    end
  end

  local _, parent = string.match(name, "^([^.]+)%.(.+)$")
  if parent and string.find(parent, ".", 1, true) then
    return get_domain_id(ctx, parent)
  end
  return nil, "ibmcloud no data found for domain: " .. name
end

local function record_value(record)
  return tostring(record.data or record.value or "")
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)

  local domain = fqdn
  local domain_id, domainErr = get_domain_id(ctx, domain)
  if not domain_id then return nil, domainErr end

  local response, err = api_request(ctx, "POST",
    "/SoftLayer_Dns_Domain/" .. lactssl.encoding.url_path_escape(domain_id)
      .. "/createTxtRecord", {
      parameters = { fqdn, challenge.value, ttl },
    })
  if err then return nil, err end
  if not response.ok then
    return nil, "ibmcloud create TXT record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)

  local domain_id, domainErr = get_domain_id(ctx, fqdn)
  if not domain_id then
    local text = lower(tostring(domainErr))
    if string.find(text, "no data found", 1, true) then return true end
    return nil, domainErr
  end

  local response, err = api_request(ctx, "GET",
    "/SoftLayer_Dns_Domain/" .. lactssl.encoding.url_path_escape(domain_id)
      .. "/getResourceRecords", nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "ibmcloud list resource records failed: " .. describe(response)
  end
  local records, decodeErr = decode(response, "list resource records")
  if decodeErr then return nil, decodeErr end
  if type(records) ~= "table" then return true end

  local removed = false
  for _, record in ipairs(records) do
    local record_type = lower(tostring(record.type or ""))
    local record_host = tostring(record.host or "")
    local value = record_value(record)
    if record.id ~= nil and record_type == "txt" and record_host == fqdn
      and (value == challenge.value or value == '"' .. challenge.value .. '"') then
      local deleteResponse, deleteErr = api_request(ctx, "DELETE",
        "/SoftLayer_Dns_Domain_ResourceRecord/"
          .. lactssl.encoding.url_path_escape(tostring(record.id)), nil)
      if deleteErr then return nil, deleteErr end
      if deleteResponse.status ~= 404 and not deleteResponse.ok then
        return nil, "ibmcloud delete resource record failed: " .. describe(deleteResponse)
      end
      removed = true
    end
  end

  return true
end

return plugin
