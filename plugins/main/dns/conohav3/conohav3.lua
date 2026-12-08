-- lactssl-plugin-files: {"i18n.json":"be2881d8652e4fec852c15d95a000c92de9c246a59e1797de1526589c7b1b4dc","plugin.json":"fe3722b7db1f8f25ace20acd410fd5a4d9f1e060080039540346fe4d895b52a3"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "conohav3",
  name = "ConoHa V3",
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
            key = "conohav3_region",
            label = "",
            label_key = "meta.field.region.label",
            type = "text",
          },
          {
            key = "conohav3_tenant_id",
            label = "Tenant ID",
            type = "text",
          },
          {
            key = "conohav3_api_user_id",
            label = "API User ID",
            type = "text",
          },
          {
            key = "conohav3_api_password",
            label = "API Password",
            secret = true,
            type = "password",
          },
        },
        id = "conohav3",
        name = "ConoHa V3",
      },
    },
  },
}

local function trim_dot(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function truncate(text)
  text = lactssl.util.trim(text or "")
  if #text > 300 then
    return string.sub(text, 1, 300) .. "..."
  end
  return text
end

local function decode(body)
  if not body or lactssl.util.trim(body) == "" then
    return nil
  end
  return lactssl.json.decode(body)
end

local function candidates(fqdn)
  local domain = trim_dot(fqdn)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do
    labels[#labels + 1] = label
  end
  local out = {}
  if #labels >= 2 then
    for index = 1, #labels - 1 do
      if string.sub(labels[index], 1, 1) ~= "_" then
        local suffix = {}
        for position = index, #labels do
          suffix[#suffix + 1] = labels[position]
        end
        out[#out + 1] = lactssl.util.join(suffix, ".")
      end
    end
  end
  return out
end

local function settings(ctx)
  local cfg = ctx.config or {}
  local region = lactssl.cfg.string(cfg, "conohav3_region", "c3j1")
  local tenant_id = lactssl.cfg.string(cfg, "conohav3_tenant_id", "")
  local user_id = lactssl.cfg.string(cfg, "conohav3_api_user_id", "")
  local password = lactssl.cfg.string(cfg, "conohav3_api_password", "")
  if tenant_id == "" or user_id == "" or password == "" then
    return nil, "conohav3 tenant_id, api_user_id and api_password are required"
  end
  return {
    region = region,
    tenant_id = tenant_id,
    user_id = user_id,
    password = password,
  }
end

local function get_token(config)
  local res, err = lactssl.http.request({
    method = "POST",
    url = "https://identity." .. config.region .. ".conoha.io/v3/auth/tokens",
    headers = { ["Accept"] = "application/json" },
    json = {
      auth = {
        identity = {
          methods = { "password" },
          password = {
            user = {
              id = config.user_id,
              password = config.password,
            },
          },
        },
        scope = {
          project = {
            id = config.tenant_id,
          },
        },
      },
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "conohav3 login failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  local token = res.headers and res.headers["x-subject-token"] or nil
  if not token or token == "" then
    return nil, "conohav3 login response has no x-subject-token"
  end
  return token
end

local function list_domains(config, token)
  local res, err = lactssl.http.request({
    method = "GET",
    url = "https://dns-service." .. config.region .. ".conoha.io/v1/domains",
    headers = {
      ["Accept"] = "application/json",
      ["X-Auth-Token"] = token,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "conohav3 list domains failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  local payload = decode(res.body)
  local domains = type(payload) == "table" and payload.domains or nil
  if type(domains) ~= "table" then
    return nil, "conohav3 list domains response has no domains"
  end
  return domains
end

local function find_domain(config, token, fqdn)
  local domains, err = list_domains(config, token)
  if err then return nil, err end
  for _, candidate in ipairs(candidates(fqdn)) do
    for _, domain in ipairs(domains) do
      if type(domain) == "table" and type(domain.name) == "string"
        and string.lower(trim_dot(domain.name)) == string.lower(candidate) then
        return domain
      end
    end
  end
  return nil, "conohav3: could not find domain for " .. trim_dot(fqdn)
end

local function create_record(config, token, domain, fqdn, value)
  local res, err = lactssl.http.request({
    method = "POST",
    url = "https://dns-service." .. config.region .. ".conoha.io/v1/domains/"
      .. lactssl.encoding.url_path_escape(domain.uuid) .. "/records",
    headers = {
      ["Accept"] = "application/json",
      ["X-Auth-Token"] = token,
    },
    json = {
      name = fqdn,
      type = "TXT",
      data = value,
      ttl = 60,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "conohav3 create record failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  return true
end

local function find_record(config, token, domain, fqdn, value)
  local res, err = lactssl.http.request({
    method = "GET",
    url = "https://dns-service." .. config.region .. ".conoha.io/v1/domains/"
      .. lactssl.encoding.url_path_escape(domain.uuid) .. "/records",
    headers = {
      ["Accept"] = "application/json",
      ["X-Auth-Token"] = token,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "conohav3 list records failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  local payload = decode(res.body)
  local records = type(payload) == "table" and payload.records or nil
  if type(records) ~= "table" then
    return nil, "conohav3 list records response has no records"
  end
  for _, record in ipairs(records) do
    if type(record) == "table"
      and string.lower(trim_dot(record.name)) == string.lower(trim_dot(fqdn))
      and string.upper(tostring(record.type or "")) == "TXT"
      and tostring(record.data or "") == value then
      return record
    end
  end
  return nil
end

local function delete_record(config, token, domain, record)
  local res, err = lactssl.http.request({
    method = "DELETE",
    url = "https://dns-service." .. config.region .. ".conoha.io/v1/domains/"
      .. lactssl.encoding.url_path_escape(domain.uuid) .. "/records/"
      .. lactssl.encoding.url_path_escape(record.uuid),
    headers = {
      ["Accept"] = "application/json",
      ["X-Auth-Token"] = token,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "conohav3 delete record failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config, configErr = settings(ctx)
  if configErr then return nil, configErr end
  local challenge = lactssl.record.get(ctx)
  local token, tokenErr = get_token(config)
  if tokenErr then return nil, tokenErr end
  local domain, zoneErr = find_domain(config, token, challenge.fqdn)
  if zoneErr then return nil, zoneErr end
  return create_record(config, token, domain, challenge.fqdn, challenge.value)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config, configErr = settings(ctx)
  if configErr then return nil, configErr end
  local challenge = lactssl.record.get(ctx)
  local token, tokenErr = get_token(config)
  if tokenErr then return nil, tokenErr end
  local domain, zoneErr = find_domain(config, token, challenge.fqdn)
  if zoneErr then return nil, zoneErr end
  local record, findErr = find_record(config, token, domain, challenge.fqdn, challenge.value)
  if findErr then return nil, findErr end
  if not record then return true end
  return delete_record(config, token, domain, record)
end

return plugin
