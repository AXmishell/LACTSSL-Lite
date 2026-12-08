-- lactssl-plugin-files: {"i18n.json":"4b51d5eae401b7edd4cc7aecb38dae243bd3fba54a452d82cb7558d474ab3642","plugin.json":"dedfb972f0a0a504494519bffbda172262b53de7d6316a00ec9e9c335c91943e"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "com35",
  name = "35.com/三五互联",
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
            key = "com35_username",
            label = "",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "com35_password",
            label = "",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "com35",
        name = "35.com/三五互联",
      },
    },
  },
}

local base_url = "https://api.35.cn/api/v2/domain/"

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

local function norm_value(value)
  value = tostring(value or "")
  if #value >= 2 and string.sub(value, 1, 1) == '"' and string.sub(value, -1) == '"' then
    return string.sub(value, 2, -2)
  end
  return value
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

local function credentials(ctx)
  local cfg = ctx.config or {}
  local username = lactssl.cfg.string(cfg, "com35_username", "")
  local password = lactssl.cfg.string(cfg, "com35_password", "")
  if username == "" or password == "" then
    return nil, nil, "com35 username and password are required"
  end
  return username, password
end

local function request(ctx, act, fields)
  local username, password, credErr = credentials(ctx)
  if credErr then return nil, credErr end
  local timestamp = tostring(lactssl.time.now_milli())
  local form = {
    username = username,
    time = timestamp,
    token = lactssl.crypto.md5(username .. password .. timestamp),
  }
  for key, value in pairs(fields or {}) do
    form[key] = value
  end
  local res, err = lactssl.http.request({
    method = "POST",
    url = base_url,
    query = { act = act },
    form = form,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local payload = decode(res.body)
  if not res.ok then
    return nil, "35.com " .. act .. " failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  if type(payload) ~= "table" then
    return nil, "35.com " .. act .. " returned an invalid response: " .. truncate(res.body)
  end
  return payload
end

local function list_records(ctx, zone)
  local payload, err = request(ctx, "getdnsrecord", {
    domain = zone,
    limit = "200",
    pageno = "1",
  })
  if err then return nil, err end
  if tostring(payload.result) ~= "200" then
    return nil, tostring(payload.errcode or "") .. ": " .. tostring(payload.msg or payload.result)
  end
  local data = payload.data
  local items = type(data) == "table" and data.items or nil
  if type(items) ~= "table" then
    return {}
  end
  return items
end

local function find_zone(ctx, fqdn)
  local lastErr = "zone not found"
  for _, candidate in ipairs(candidates(fqdn)) do
    local items, err = list_records(ctx, candidate)
    if items then
      return candidate, items
    end
    lastErr = err or lastErr
  end
  return nil, nil, "35.com: could not find zone for " .. trim_dot(fqdn) .. " (" .. tostring(lastErr) .. ")"
end

local function add_record(ctx, zone, fqdn, value)
  local payload, err = request(ctx, "adddnsrecord", {
    domain = zone,
    host = subdomain(fqdn, zone),
    type = "TXT",
    value = value,
    ttl = "60",
  })
  if err then return nil, err end
  if tostring(payload.result) ~= "200" then
    return nil, "35.com add record failed: " .. tostring(payload.errcode or "") .. ": " .. tostring(payload.msg or payload.result)
  end
  return true
end

local function delete_record(ctx, zone, id)
  local payload, err = request(ctx, "deldnsrecord", {
    domain = zone,
    id = tostring(id),
  })
  if err then return nil, err end
  if tostring(payload.result) ~= "200" then
    return nil, "35.com delete record failed: " .. tostring(payload.errcode or "") .. ": " .. tostring(payload.msg or payload.result)
  end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone, items, zoneErr = find_zone(ctx, challenge.fqdn)
  if zoneErr then return nil, zoneErr end
  local host = subdomain(challenge.fqdn, zone)
  for _, record in ipairs(items) do
    if type(record) == "table"
      and string.lower(tostring(record.item or "")) == string.lower(host)
      and string.upper(tostring(record.type or "")) == "TXT"
      and norm_value(record.value) == challenge.value then
      return true
    end
  end
  return add_record(ctx, zone, challenge.fqdn, challenge.value)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local zone, items, zoneErr = find_zone(ctx, challenge.fqdn)
  if zoneErr then return nil, zoneErr end
  local host = subdomain(challenge.fqdn, zone)
  for _, record in ipairs(items) do
    if type(record) == "table"
      and string.lower(tostring(record.item or "")) == string.lower(host)
      and string.upper(tostring(record.type or "")) == "TXT"
      and norm_value(record.value) == challenge.value then
      local ok, deleteErr = delete_record(ctx, zone, record.id)
      if not ok then return nil, deleteErr end
    end
  end
  return true
end

return plugin
