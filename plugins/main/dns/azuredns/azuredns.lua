-- lactssl-plugin-files: {"i18n.json":"64b38306aea365cc3579f3720df4ae8f9c1d701d60322f2f3ace41e8c7dd4389","plugin.json":"79945a49c2ccc549798d79416a6849d2caca7af57d8ea5d4cc058b1b1f951c7b"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "azuredns",
  name = "Azure DNS",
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
            help_key = "meta.field.azure_credentials.help",
            key = "tenant_id",
            label = "",
            label_key = "meta.field.tenant_id.label",
            type = "text",
          },
          {
            help_key = "meta.field.azure_credentials.help",
            key = "client_id",
            label = "",
            label_key = "meta.field.client_id.label",
            type = "text",
          },
          {
            help_key = "meta.field.azure_credentials.help",
            key = "client_secret",
            label = "",
            label_key = "meta.field.client_secret.label",
            secret = true,
            type = "password",
          },
          {
            help_key = "meta.field.azure_credentials.help",
            key = "subscription_id",
            label = "",
            label_key = "meta.field.subscription_id.label",
            type = "text",
          },
          {
            help_key = "meta.field.azure_credentials.help",
            key = "resource_group",
            label = "",
            label_key = "meta.field.resource_group.label",
            type = "text",
          },
          {
            help_key = "meta.field.zone_name.help",
            key = "zone_name",
            label = "",
            label_key = "meta.field.zone_name.label",
            type = "text",
          },
          {
            default = "public",
            key = "azure_environment",
            label = "",
            label_key = "meta.field.azure_environment.label",
            options = {
              {
                label = "public",
                value = "public",
              },
              {
                label = "china",
                value = "china",
              },
              {
                label = "usgovernment",
                value = "usgovernment",
              },
            },
            type = "select",
          },
          {
            default = "false",
            help_key = "meta.field.private_zone.help",
            key = "private_zone",
            label = "",
            label_key = "meta.field.private_zone.label",
            options = {
              {
                label = "",
                label_key = "meta.field.boolean.false",
                value = "false",
              },
              {
                label = "",
                label_key = "meta.field.boolean.true",
                value = "true",
              },
            },
            type = "select",
          },
        },
        id = "azuredns",
        name = "Azure DNS",
      },
    },
  },
}

local ttl = 60
local environments = {
  public = {
    login = "https://login.microsoftonline.com",
    management = "https://management.azure.com",
  },
  china = {
    login = "https://login.chinacloudapi.cn",
    management = "https://management.chinacloudapi.cn",
  },
  usgovernment = {
    login = "https://login.microsoftonline.us",
    management = "https://management.usgovcloudapi.net",
  },
}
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

local function unfqdn(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function lower(value)
  return string.lower(unfqdn(value))
end

local function describe(response)
  local body = trim(response and response.body or "")
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  local data = lactssl.json.decode(body)
  if type(data) == "table" then
    local message = data.error_description or data.message or (type(data.error) == "table" and data.error.message) or data.error
    if type(message) == "string" and trim(message) ~= "" then
      return lactssl.util.truncate_utf8(message, 300)
    end
  end
  return lactssl.util.truncate_utf8(body, 300)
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
    local response = lactssl.http.request({
      method = "GET",
      url = url,
      query = { name = name, type = "SOA" },
      headers = { ["Accept"] = "application/dns-json" },
      timeout_ms = 8000,
    })
    if response and response.ok then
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
  local labels = labels_of(fqdn)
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

local function find_zone(fqdn)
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

local function environment(ctx)
  local name = string.lower(trim(lactssl.cfg.string(ctx.config or {}, "azure_environment", "public")))
  if name == "" then name = "public" end
  local value = environments[name]
  if not value then return nil, "azuredns unknown environment: " .. name end
  return value
end

local function credentials(ctx)
  local config = ctx.config or {}
  local tenant = trim(lactssl.cfg.string(config, "tenant_id", ""))
  local client = trim(lactssl.cfg.string(config, "client_id", ""))
  local secret = trim(lactssl.cfg.string(config, "client_secret", ""))
  if tenant == "" then return nil, "azuredns tenant_id is required" end
  if client == "" then return nil, "azuredns client_id is required" end
  if secret == "" then return nil, "azuredns client_secret is required" end
  local env, envErr = environment(ctx)
  if not env then return nil, envErr end
  return { tenant = tenant, client = client, secret = secret, env = env }
end

local function access_token(ctx)
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr, nil end
  local response, err = lactssl.http.request({
    method = "POST",
    url = cred.env.login .. "/" .. lactssl.encoding.url_path_escape(cred.tenant) .. "/oauth2/v2.0/token",
    form = {
      grant_type = "client_credentials",
      client_id = cred.client,
      client_secret = cred.secret,
      scope = cred.env.management .. "/.default",
    },
    timeout_ms = 30000,
  })
  if err then return nil, err, nil end
  if not response.ok then
    return nil, "azuredns token request failed: " .. describe(response), nil
  end
  local data = lactssl.json.decode(response.body or "")
  local token = type(data) == "table" and trim(data.access_token) or ""
  if token == "" then return nil, "azuredns token response did not contain access_token", nil end
  return token, nil, cred.env
end

local function api(ctx, token, method, url, payload)
  local options = {
    method = method,
    url = url,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. token,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then
    options.json = payload
    options.headers["Content-Type"] = "application/json"
  end
  return lactssl.http.request(options)
end

local function is_private(ctx)
  return lactssl.cfg.bool(ctx.config or {}, "private_zone")
end

local function management_endpoint(ctx)
  local env = environment(ctx)
  if not env then return "https://management.azure.com" end
  return env.management
end

local function zone_kind(ctx)
  if is_private(ctx) then
    return "privateDnsZones", "2020-06-01"
  end
  return "dnsZones", "2018-05-01"
end

local function zone_list_url(ctx, subscription)
  local kind, version = zone_kind(ctx)
  return management_endpoint(ctx) .. "/subscriptions/" .. lactssl.encoding.url_path_escape(subscription)
    .. "/providers/Microsoft.Network/" .. kind .. "?api-version=" .. version
end

local function zone_record_path(ctx, subscription, resource_group, zone, record)
  local kind, version = zone_kind(ctx)
  return management_endpoint(ctx) .. "/subscriptions/" .. lactssl.encoding.url_path_escape(subscription)
    .. "/resourceGroups/" .. lactssl.encoding.url_path_escape(resource_group)
    .. "/providers/Microsoft.Network/" .. kind .. "/" .. lactssl.encoding.url_path_escape(zone)
    .. "/TXT/" .. lactssl.encoding.url_path_escape(record) .. "?api-version=" .. version
end

local function discover_resource_group(ctx, token, subscription, zone)
  local url = zone_list_url(ctx, subscription)
  local pages = 0
  while url and url ~= "" and pages < 20 do
    local response, err = api(ctx, token, "GET", url, nil)
    if err then return nil, err end
    if not response.ok then
      return nil, "azuredns list zones failed: " .. describe(response)
    end
    local data = lactssl.json.decode(response.body or "")
    if type(data) ~= "table" then return nil, "azuredns list zones returned invalid JSON" end
    for _, item in ipairs(data.value or {}) do
      if type(item) == "table" and lower(item.name) == zone then
        local id = tostring(item.id or "")
        local rg = string.match(id, "[Rr]esource[Gg]roups/([^/]+)")
        if rg and rg ~= "" then return rg end
      end
    end
    url = data.nextLink
    pages = pages + 1
  end
  return nil, "azuredns could not find zone " .. zone .. " in subscription " .. subscription
end

local function resolve_zone(ctx, token, fqdn)
  local config = ctx.config or {}
  local zone = lower(lactssl.cfg.string(config, "zone_name", ""))
  if zone == "" then zone = find_zone(fqdn) end
  if zone == "" then return nil, nil, nil, "azuredns could not determine the zone for " .. fqdn end
  if not zone_is_suffix(zone, fqdn) then
    return nil, nil, nil, "azuredns zone " .. zone .. " is not a suffix of " .. fqdn
  end

  local subscription = trim(lactssl.cfg.string(config, "subscription_id", ""))
  local resource_group = trim(lactssl.cfg.string(config, "resource_group", ""))
  if subscription == "" then
    return nil, nil, nil, "azuredns subscription_id is required"
  end
  if resource_group == "" then
    local rg, err = discover_resource_group(ctx, token, subscription, zone)
    if not rg then return nil, nil, nil, err end
    resource_group = rg
  end
  return subscription, resource_group, zone
end

local function record_name(fqdn, zone)
  if fqdn == zone then return "@" end
  local suffix = "." .. zone
  if lactssl.util.has_suffix(fqdn, suffix) then
    return string.sub(fqdn, 1, #fqdn - #suffix)
  end
  return nil
end

local function same_value(actual, expected)
  actual = tostring(actual or "")
  return actual == expected or actual == '"' .. expected .. '"'
end

local function txt_values(body)
  local values = {}
  local data = lactssl.json.decode(body or "")
  if type(data) ~= "table" then return values end
  local properties = data.properties
  if type(properties) ~= "table" then return values end
  local records = properties.TXTRecords or properties.txtRecords
  if type(records) ~= "table" then return values end
  for _, record in ipairs(records) do
    if type(record) == "table" then
      local list = record.value
      if type(list) == "table" then
        for _, item in ipairs(list) do values[#values + 1] = tostring(item) end
      elseif list ~= nil then
        values[#values + 1] = tostring(list)
      end
    end
  end
  return values
end

local function payload(ctx, values)
  local records = {}
  for _, value in ipairs(values) do
    records[#records + 1] = { value = { value } }
  end
  if is_private(ctx) then
    return { properties = { ttl = ttl, txtRecords = lactssl.json.array(records) } }
  end
  return { properties = { TTL = ttl, TXTRecords = lactssl.json.array(records) } }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local token, tokenErr = access_token(ctx)
  if not token then return nil, tokenErr end

  local subscription, resource_group, zone, zoneErr = resolve_zone(ctx, token, fqdn)
  if not subscription then return nil, zoneErr end
  local record = record_name(fqdn, zone)
  if not record then return nil, "azuredns could not extract a record name for " .. fqdn end

  local url = zone_record_path(ctx, subscription, resource_group, zone, record)
  local response, err = api(ctx, token, "GET", url, nil)
  if err then return nil, err end

  local values = {}
  if response.status ~= 404 then
    if not response.ok then
      return nil, "azuredns get txt record failed: " .. describe(response)
    end
    values = txt_values(response.body)
    for _, value in ipairs(values) do
      if same_value(value, challenge.value) then return true end
    end
  end
  values[#values + 1] = challenge.value

  local result, putErr = api(ctx, token, "PUT", url, payload(ctx, values))
  if putErr then return nil, putErr end
  if not result.ok then
    return nil, "azuredns update txt record failed: " .. describe(result)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local token, tokenErr = access_token(ctx)
  if not token then return nil, tokenErr end

  local subscription, resource_group, zone, zoneErr = resolve_zone(ctx, token, fqdn)
  if not subscription then return nil, zoneErr end
  local record = record_name(fqdn, zone)
  if not record then return nil, "azuredns could not extract a record name for " .. fqdn end

  local url = zone_record_path(ctx, subscription, resource_group, zone, record)
  local response, err = api(ctx, token, "GET", url, nil)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "azuredns get txt record failed: " .. describe(response)
  end

  local remaining = {}
  local removed = false
  for _, value in ipairs(txt_values(response.body)) do
    if same_value(value, challenge.value) then
      removed = true
    else
      remaining[#remaining + 1] = value
    end
  end
  if not removed then return true end

  local result, resultErr
  if #remaining == 0 then
    result, resultErr = api(ctx, token, "DELETE", url, nil)
  else
    result, resultErr = api(ctx, token, "PUT", url, payload(ctx, remaining))
  end
  if resultErr then return nil, resultErr end
  if result.status == 404 then return true end
  if not result.ok then
    return nil, "azuredns remove txt record failed: " .. describe(result)
  end
  return true
end

return plugin
