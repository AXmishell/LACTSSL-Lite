-- lactssl-plugin-files: {"i18n.json":"2ee74eb63be185ff064220cf7d00cfa42e5ac27bb32eebd3d36983da9eec3334","plugin.json":"32d2f5906b792fd29cea4ba12aed17c3759dc8d72a9e348eef1fa80727b87cf5"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "cloudns",
  name = "ClouDNS",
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
            key = "auth_id",
            label = "",
            label_key = "meta.field.auth_id.label",
            required = true,
            type = "text",
          },
          {
            help_key = "meta.field.sub_auth_id.help",
            key = "sub_auth_id",
            label = "",
            label_key = "meta.field.sub_auth_id.label",
            type = "text",
          },
          {
            key = "auth_password",
            label = "",
            label_key = "meta.field.auth_password.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "cloudns",
        name = "ClouDNS",
      },
    },
  },
}

local base_url = "https://api.cloudns.net/dns/"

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

local function subdomain(fqdn, zone)
  local name = trim_dot(fqdn)
  local apex = trim_dot(zone)
  if string.lower(name) == string.lower(apex) then
    return "@"
  end
  local suffix = "." .. apex
  if string.lower(string.sub(name, -#suffix)) == string.lower(suffix) then
    return string.sub(name, 1, #name - #suffix)
  end
  return name
end

local function auth_params(ctx)
  local cfg = ctx.config or {}
  local auth_id = lactssl.cfg.string(cfg, "auth_id", "")
  local sub_auth_id = lactssl.cfg.string(cfg, "sub_auth_id", "")
  local password = lactssl.cfg.string(cfg, "auth_password", "")
  if password == "" then
    return nil, "cloudns auth_password is required"
  end
  if auth_id == "" and sub_auth_id == "" then
    return nil, "cloudns auth_id or sub_auth_id is required"
  end
  local params = {}
  if sub_auth_id ~= "" then
    params["sub-auth-id"] = sub_auth_id
  else
    params["auth-id"] = auth_id
  end
  params["auth-password"] = password
  return params
end

local function call(ctx, method, path, extra)
  local params, authErr = auth_params(ctx)
  if authErr then return nil, authErr end
  for key, value in pairs(extra or {}) do
    params[key] = value
  end
  local res, err = lactssl.http.request({
    method = method,
    url = base_url .. path,
    query = params,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if res.status == 401 or res.status == 403 then
    return nil, "cloudns authentication failed (HTTP " .. tostring(res.status) .. ")"
  end
  return res
end

local function find_zone(ctx, fqdn)
  for _, candidate in ipairs(candidates(fqdn)) do
    local res, err = call(ctx, "GET", "get-zone-info.json", { ["domain-name"] = candidate })
    if err then return nil, err end
    if res.ok then
      local zone = decode(res.body)
      if type(zone) == "table" and type(zone.name) == "string"
        and string.lower(trim_dot(zone.name)) == string.lower(candidate) then
        return trim_dot(zone.name)
      end
    end
  end
  return nil, "cloudns: could not find zone for " .. trim_dot(fqdn)
end

local function add_record(ctx, zone, fqdn, value)
  local res, err = call(ctx, "POST", "add-record.json", {
    ["domain-name"] = zone,
    host = subdomain(fqdn, zone),
    record = value,
    ttl = "60",
    ["record-type"] = "TXT",
  })
  if err then return nil, err end
  local result = decode(res.body)
  if type(result) ~= "table" or result.status ~= "Success" then
    return nil, "cloudns add record failed: " .. truncate(res.body)
  end
  return true
end

local function list_records(ctx, zone, fqdn)
  local host = subdomain(fqdn, zone)
  local res, err = call(ctx, "GET", "records.json", {
    ["domain-name"] = zone,
    host = host,
    type = "TXT",
  })
  if err then return nil, err end
  local records = decode(res.body)
  local out = {}
  if type(records) == "table" then
    for _, record in pairs(records) do
      if type(record) == "table" and record.id ~= nil
        and string.lower(trim_dot(tostring(record.host or ""))) == string.lower(host)
        and string.upper(tostring(record.type or "")) == "TXT" then
        out[#out + 1] = tostring(record.id)
      end
    end
  end
  return out
end

local function remove_record(ctx, zone, id)
  local res, err = call(ctx, "POST", "delete-record.json", {
    ["domain-name"] = zone,
    ["record-id"] = id,
  })
  if err then return nil, err end
  local result = decode(res.body)
  if type(result) ~= "table" or result.status ~= "Success" then
    return nil, "cloudns delete record failed: " .. truncate(res.body)
  end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone, err = find_zone(ctx, challenge.fqdn)
  if err then return nil, err end
  return add_record(ctx, zone, challenge.fqdn, challenge.value)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone, err = find_zone(ctx, challenge.fqdn)
  if err then return nil, err end
  local ids, listErr = list_records(ctx, zone, challenge.fqdn)
  if listErr then return nil, listErr end
  for _, id in ipairs(ids) do
    local ok, removeErr = remove_record(ctx, zone, id)
    if not ok then return nil, removeErr end
  end
  return true
end

return plugin
