-- lactssl-plugin-files: {"i18n.json":"bd8c20466102582105afbff098420080aecf39fb4d3cd4e07a43cebd708f0e1a","plugin.json":"4ecc14804a0695ce7de3857903ac2ffddf1cc9dfeb05edee369a0ce6f9efa600"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "designate",
  name = "Designate DNSaaS for Openstack",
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
            key = "os_auth_url",
            label = "OS Auth URL",
            type = "text",
          },
          {
            key = "os_username",
            label = "OS Username",
            type = "text",
          },
          {
            key = "os_password",
            label = "OS Password",
            secret = true,
            type = "password",
          },
          {
            key = "os_user_id",
            label = "OS User ID",
            type = "text",
          },
          {
            key = "os_application_credential_id",
            label = "OS Application Credential ID",
            type = "text",
          },
          {
            key = "os_application_credential_name",
            label = "OS Application Credential Name",
            type = "text",
          },
          {
            key = "os_application_credential_secret",
            label = "OS Application Credential Secret",
            secret = true,
            type = "password",
          },
          {
            key = "os_tenant_name",
            label = "OS Tenant Name",
            type = "text",
          },
          {
            key = "os_region_name",
            label = "OS Region Name",
            type = "text",
          },
          {
            key = "os_project_id",
            label = "OS Project ID",
            type = "text",
          },
          {
            key = "designate_zone_name",
            label = "Designate Zone Name",
            type = "text",
          },
          {
            key = "os_cloud",
            label = "OS Cloud",
            type = "text",
          },
        },
        id = "designate",
        name = "Designate DNSaaS for Openstack",
      },
    },
  },
}

local ttl = 10
local doh_urls = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://cloudflare-dns.com/dns-query",
}
local second_level = {
  ["co.uk"] = true, ["org.uk"] = true, ["me.uk"] = true,
  ["com.au"] = true, ["net.au"] = true, ["org.au"] = true,
  ["co.jp"] = true, ["co.nz"] = true, ["co.za"] = true,
  ["com.cn"] = true, ["net.cn"] = true, ["org.cn"] = true, ["gov.cn"] = true,
  ["com.hk"] = true, ["com.tw"] = true, ["co.kr"] = true, ["com.sg"] = true,
  ["com.mx"] = true, ["com.tr"] = true, ["co.in"] = true, ["co.il"] = true,
  ["com.ar"] = true, ["com.pl"] = true, ["co.id"] = true, ["com.my"] = true,
  ["com.vn"] = true, ["co.th"] = true, ["com.ph"] = true, ["com.br"] = true,
}

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function lower(value)
  return string.lower(strip_dot(value))
end

local function describe(response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return body
end

local function labels_of(name)
  local labels = {}
  for label in string.gmatch(name, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function soa_name(data)
  for _, key in ipairs({ "Answer", "Authority" }) do
    local records = data[key]
    if type(records) == "table" then
      for _, record in ipairs(records) do
        if tonumber(record.type or 0) == 6 and record.name then
          local owner = lower(tostring(record.name))
          if owner ~= "" then return owner end
        end
      end
    end
  end
  return nil
end

local function lookup_soa(name)
  for _, url in ipairs(doh_urls) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = url,
      query = { name = name, type = "SOA" },
      headers = { ["Accept"] = "application/dns-json" },
      timeout_ms = 8000,
    })
    if not err and response.ok then
      local data = lactssl.json.decode(response.body or "")
      if type(data) == "table" then
        local owner = soa_name(data)
        if owner then return owner end
      end
    end
  end
  return nil
end

local function guessed_zone(fqdn)
  local labels = labels_of(lower(fqdn))
  if #labels <= 2 then return table.concat(labels, ".") end
  local last_two = labels[#labels - 1] .. "." .. labels[#labels]
  if second_level[last_two] and #labels >= 3 then
    return labels[#labels - 2] .. "." .. last_two
  end
  return last_two
end

local function zone_is_suffix(zone, fqdn)
  return #labels_of(zone) >= 2 and (zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone))
end

local function find_zone_name(fqdn)
  local owner = lookup_soa(fqdn)
  if owner and zone_is_suffix(owner, fqdn) then return owner end
  local labels = labels_of(fqdn)
  for index = 2, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    owner = lookup_soa(candidate)
    if owner and zone_is_suffix(owner, candidate) then return owner end
  end
  return guessed_zone(fqdn)
end

local function config_of(ctx)
  local cfg = (ctx and ctx.config) or {}
  local auth_url = trim(lactssl.cfg.string(cfg, "os_auth_url", ""))
  auth_url = (string.gsub(auth_url, "/+$", ""))
  local zone_name = trim(lactssl.cfg.string(cfg, "designate_zone_name", ""))
  if zone_name ~= "" then zone_name = lower(zone_name) end
  return {
    auth_url = auth_url,
    username = trim(lactssl.cfg.string(cfg, "os_username", "")),
    password = trim(lactssl.cfg.string(cfg, "os_password", "")),
    user_id = trim(lactssl.cfg.string(cfg, "os_user_id", "")),
    app_id = trim(lactssl.cfg.string(cfg, "os_application_credential_id", "")),
    app_name = trim(lactssl.cfg.string(cfg, "os_application_credential_name", "")),
    app_secret = trim(lactssl.cfg.string(cfg, "os_application_credential_secret", "")),
    tenant_name = trim(lactssl.cfg.string(cfg, "os_tenant_name", "")),
    region_name = trim(lactssl.cfg.string(cfg, "os_region_name", "")),
    project_id = trim(lactssl.cfg.string(cfg, "os_project_id", "")),
    zone_name = zone_name,
    cloud = trim(lactssl.cfg.string(cfg, "os_cloud", "")),
  }
end

local function validate(config)
  if config.cloud ~= "" then
    return nil, "designate: OS_CLOUD requires reading clouds.yaml, which the Lua sandbox does not support; configure os_auth_url and credentials directly"
  end
  if config.auth_url == "" then return nil, "designate: OS auth URL is required" end
  if config.app_id ~= "" or config.app_name ~= "" then
    if config.app_secret == "" then
      return nil, "designate: application credential secret is required"
    end
    if config.app_id == "" and config.user_id == "" and config.username == "" then
      return nil, "designate: application credential name requires OS user ID or username"
    end
    return true
  end
  if config.username == "" and config.user_id == "" then
    return nil, "designate: OS username or user ID is required"
  end
  if config.password == "" then return nil, "designate: OS password is required" end
  return true
end

local function token_url(auth_url)
  if string.find(auth_url, "/v3$") or string.find(auth_url, "/v3%.0$") then
    return auth_url .. "/auth/tokens"
  end
  return auth_url .. "/v3/auth/tokens"
end

local function auth_body(config)
  local identity
  if config.app_id ~= "" or config.app_name ~= "" then
    local credential = { secret = config.app_secret }
    if config.app_id ~= "" then
      credential.id = config.app_id
    else
      credential.name = config.app_name
      if config.user_id ~= "" then
        credential.user = { id = config.user_id }
      else
        credential.user = { name = config.username, domain = { name = "Default" } }
      end
    end
    identity = {
      methods = { "application_credential" },
      application_credential = credential,
    }
  else
    local user
    if config.user_id ~= "" then
      user = { id = config.user_id, password = config.password }
    else
      user = { name = config.username, password = config.password, domain = { name = "Default" } }
    end
    identity = {
      methods = { "password" },
      password = { user = user },
    }
  end

  local auth = { identity = identity }
  if config.project_id ~= "" then
    auth.scope = { project = { id = config.project_id } }
  elseif config.tenant_name ~= "" then
    auth.scope = { project = { name = config.tenant_name, domain = { name = "Default" } } }
  end
  return { auth = auth }
end

local function authorize(config)
  local response, err = lactssl.http.request({
    method = "POST",
    url = token_url(config.auth_url),
    headers = { ["Accept"] = "application/json" },
    json = auth_body(config),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "designate authorize failed: " .. describe(response)
  end

  local token = response.headers and response.headers["x-subject-token"]
  if token == nil or trim(token) == "" then
    return nil, "designate authorize returned no X-Subject-Token"
  end

  local data, decodeErr = lactssl.json.decode(response.body or "")
  if decodeErr or type(data) ~= "table" then
    return nil, "designate token response is invalid"
  end

  local catalog = (data.token or {}).catalog
  local endpoint
  if type(catalog) == "table" then
    for _, service in ipairs(catalog) do
      if type(service) == "table" and tostring(service.type or "") == "dns" then
        for _, item in ipairs(service.endpoints or {}) do
          if type(item) == "table" and tostring(item.interface or "") == "public"
            and (config.region_name == "" or tostring(item.region or "") == config.region_name) then
            endpoint = tostring(item.url or "")
            if endpoint ~= "" then break end
          end
        end
      end
      if endpoint and endpoint ~= "" then break end
    end
  end
  if not endpoint or endpoint == "" then
    return nil, "designate could not find a public DNS endpoint in the service catalog"
  end

  return {
    token = trim(token),
    endpoint = (string.gsub(endpoint, "/+$", "")),
  }
end

local function call(auth, method, path, query, payload)
  local options = {
    method = method,
    url = auth.endpoint .. "/v2" .. path,
    headers = {
      ["Accept"] = "application/json",
      ["X-Auth-Token"] = auth.token,
    },
    timeout_ms = 30000,
  }
  if query ~= nil then options.query = query end
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function decode(response, action)
  if response == nil or response.body == nil or trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "designate " .. action .. " returned invalid JSON"
  end
  return data
end

local function find_zone_id(auth, zone_name)
  for _, candidate in ipairs({ zone_name, zone_name .. "." }) do
    local response, err = call(auth, "GET", "/zones", { name = candidate }, nil)
    if err then return nil, err end
    if not response.ok then
      return nil, "designate list zones failed: " .. describe(response)
    end
    local data, decodeErr = decode(response, "list zones")
    if not data then return nil, decodeErr end
    for _, zone in ipairs(data.zones or {}) do
      if type(zone) == "table" and lower(zone.name or "") == zone_name and zone.id ~= nil then
        return tostring(zone.id)
      end
    end
  end
  return nil, "designate zone not found: " .. zone_name
end

local function find_recordset(auth, zone_id, fqdn)
  for _, candidate in ipairs({ fqdn .. ".", fqdn }) do
    local response, err = call(auth, "GET",
      "/zones/" .. lactssl.encoding.url_path_escape(zone_id) .. "/recordsets",
      { name = candidate, type = "TXT" }, nil)
    if err then return nil, err end
    if not response.ok then
      return nil, "designate list recordsets failed: " .. describe(response)
    end
    local data, decodeErr = decode(response, "list recordsets")
    if not data then return nil, decodeErr end
    for _, record in ipairs(data.recordsets or {}) do
      if type(record) == "table" and lower(record.name or "") == fqdn
        and string.upper(tostring(record.type or "")) == "TXT" then
        return record
      end
    end
  end
  return nil
end

local function unquote(value)
  return (string.gsub(trim(value), '^"(.*)"$', "%1"))
end

local function record_values(record)
  local out = {}
  if type(record.records) == "table" then
    for _, value in ipairs(record.records) do out[#out + 1] = tostring(value) end
  end
  return out
end

local function contains(values, wanted)
  for _, value in ipairs(values) do
    if unquote(value) == wanted then return true end
  end
  return false
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone_name = config.zone_name
  if zone_name == "" then zone_name = find_zone_name(fqdn) end

  local auth, authErr = authorize(config)
  if not auth then return nil, authErr end

  local zone_id, zoneErr = find_zone_id(auth, zone_name)
  if not zone_id then return nil, zoneErr end

  local record, recordErr = find_recordset(auth, zone_id, fqdn)
  if recordErr then return nil, recordErr end

  if record then
    local values = record_values(record)
    if contains(values, challenge.value) then return true end
    table.insert(values, 1, challenge.value)

    local response, err = call(auth, "PUT",
      "/zones/" .. lactssl.encoding.url_path_escape(zone_id)
        .. "/recordsets/" .. lactssl.encoding.url_path_escape(tostring(record.id)),
      nil, {
        records = values,
        ttl = tonumber(record.ttl) or ttl,
        description = record.description or "ACME verification record",
      })
    if err then return nil, err end
    if not response.ok then
      return nil, "designate update recordset failed: " .. describe(response)
    end
    return true
  end

  local response, err = call(auth, "POST",
    "/zones/" .. lactssl.encoding.url_path_escape(zone_id) .. "/recordsets",
    nil, {
      name = fqdn .. ".",
      type = "TXT",
      ttl = ttl,
      description = "ACME verification record",
      records = { challenge.value },
    })
  if err then return nil, err end
  if not response.ok then
    return nil, "designate create recordset failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone_name = config.zone_name
  if zone_name == "" then zone_name = find_zone_name(fqdn) end

  local auth, authErr = authorize(config)
  if not auth then return nil, authErr end

  local zone_id, zoneErr = find_zone_id(auth, zone_name)
  if not zone_id then
    if string.find(string.lower(zoneErr or ""), "zone not found", 1, true) then
      lactssl.log.debug("designate: zone already absent for " .. zone_name)
      return true
    end
    return nil, zoneErr
  end

  local record, recordErr = find_recordset(auth, zone_id, fqdn)
  if recordErr then return nil, recordErr end
  if not record then
    lactssl.log.debug("designate: recordset already absent for " .. fqdn)
    return true
  end

  local values = record_values(record)
  local kept = {}
  local matched = false
  for _, value in ipairs(values) do
    if unquote(value) == challenge.value then
      matched = true
    else
      kept[#kept + 1] = value
    end
  end
  if not matched then return true end

  if #kept == 0 then
    local response, err = call(auth, "DELETE",
      "/zones/" .. lactssl.encoding.url_path_escape(zone_id)
        .. "/recordsets/" .. lactssl.encoding.url_path_escape(tostring(record.id)), nil, nil)
    if err then return nil, err end
    if response.status ~= 404 and not response.ok then
      return nil, "designate delete recordset failed: " .. describe(response)
    end
    return true
  end

  local response, err = call(auth, "PUT",
    "/zones/" .. lactssl.encoding.url_path_escape(zone_id)
      .. "/recordsets/" .. lactssl.encoding.url_path_escape(tostring(record.id)),
    nil, {
      records = kept,
      ttl = tonumber(record.ttl) or ttl,
      description = record.description or "ACME verification record",
    })
  if err then return nil, err end
  if response.status ~= 404 and not response.ok then
    return nil, "designate update recordset failed: " .. describe(response)
  end
  return true
end

return plugin
