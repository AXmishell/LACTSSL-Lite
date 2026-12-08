-- lactssl-plugin-files: {"i18n.json":"b74a614e025d0248df1a73fd6d31273258b0af83d5ced198163638de45f6362a","plugin.json":"bb490d0b4d89211a80f00f8b8cee04dd50e34bd3649066f27e823281e9111172"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "cpanel",
  name = "cPanel",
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
            key = "cpanel_mode",
            label = "Mode",
            type = "text",
          },
          {
            key = "cpanel_username",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "cpanel_token",
            label = "",
            label_key = "meta.field.token.label",
            secret = true,
            type = "password",
          },
          {
            key = "cpanel_base_url",
            label = "",
            label_key = "meta.field.base_url.label",
            type = "text",
          },
        },
        id = "cpanel",
        name = "cPanel",
      },
    },
  },
}

local function trim_dot(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function trim_slash(value)
  return (string.gsub(value or "", "/+$", ""))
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
  local mode = string.lower(lactssl.cfg.string(cfg, "cpanel_mode", "cpanel"))
  local username = lactssl.cfg.string(cfg, "cpanel_username", "")
  local token = lactssl.cfg.string(cfg, "cpanel_token", "")
  local base_url = trim_slash(lactssl.cfg.string(cfg, "cpanel_base_url", ""))
  if mode ~= "cpanel" and mode ~= "whm" then
    return nil, "cpanel unsupported mode: " .. mode
  end
  if username == "" or token == "" then
    return nil, "cpanel username and token are required"
  end
  if base_url == "" then
    return nil, "cpanel base_url is required"
  end
  return {
    mode = mode,
    username = username,
    token = token,
    base_url = base_url,
  }
end

local function api_base(config)
  if config.mode == "whm" then
    return config.base_url .. "/json-api"
  end
  return config.base_url .. "/execute"
end

local function headers(config)
  local prefix = config.mode == "whm" and "whm " or "cpanel "
  return {
    ["Accept"] = "application/json",
    ["Authorization"] = prefix .. config.username .. ":" .. config.token,
  }
end

local function result_ok(config, payload)
  if type(payload) ~= "table" then return false end
  if config.mode == "whm" then
    return type(payload.metadata) == "table" and tonumber(payload.metadata.result) == 1
  end
  return tonumber(payload.status) == 1
end

local function join_list(value)
  if type(value) == "table" then
    return lactssl.util.join(value, ", ")
  end
  return tostring(value or "")
end

local function result_error(config, payload)
  if type(payload) ~= "table" then return "invalid response" end
  if config.mode == "whm" then
    local metadata = payload.metadata or {}
    return tostring(metadata.command or "whm") .. " error(" .. tostring(metadata.result or "")
      .. "): " .. tostring(metadata.reason or "")
  end
  local messages = payload.messages or {}
  local errors = payload.errors or {}
  return "error(" .. tostring(payload.status or "") .. "): "
    .. join_list(errors) .. ": " .. join_list(messages)
end

local function fetch_zone(config, zone)
  local path = config.mode == "whm" and "/parse_dns_zone" or "/DNS/parse_zone"
  local query = { zone = zone }
  if config.mode == "whm" then
    query["api.version"] = "1"
  end
  local res, err = lactssl.http.request({
    method = "GET",
    url = api_base(config) .. path,
    query = query,
    headers = headers(config),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "cpanel zone lookup failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  local payload = decode(res.body)
  if not result_ok(config, payload) then
    return nil, nil
  end
  if config.mode == "whm" then
    local data = payload.data or {}
    return data.payload or {}
  end
  return payload.data or {}
end

local function find_zone(config, fqdn)
  for _, candidate in ipairs(candidates(fqdn)) do
    local records, err = fetch_zone(config, candidate)
    if err then return nil, nil, err end
    if records then
      return candidate, records
    end
  end
  return nil, nil, "cpanel: could not find zone for " .. trim_dot(fqdn)
end

local function zone_serial(config, zone, records)
  for _, trailing in ipairs({ true, false }) do
    local zone_name = trailing and (zone .. ".") or zone
    local encoded = lactssl.encoding.base64_encode(zone_name)
    for _, record in ipairs(records) do
      if type(record) == "table"
        and record.type == "record"
        and record.record_type == "SOA"
        and record.dname_b64 == encoded
        and type(record.data_b64) == "table"
        and record.data_b64[3] then
        local serial = lactssl.encoding.base64_decode(record.data_b64[3])
        if serial then
          return tonumber(serial)
        end
      end
    end
  end
  return nil, "cpanel: zone serial not found"
end

local function update_zone(config, serial, zone, action, data)
  local path = config.mode == "whm" and "/mass_edit_dns_zone" or "/DNS/mass_edit_zone"
  local query = {
    serial = tostring(serial),
    zone = zone,
    [action] = data,
  }
  if config.mode == "whm" then
    query["api.version"] = "1"
  end
  local res, err = lactssl.http.request({
    method = "GET",
    url = api_base(config) .. path,
    query = query,
    headers = headers(config),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "cpanel mass edit zone failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  local payload = decode(res.body)
  if not result_ok(config, payload) then
    return nil, "cpanel mass edit zone failed: " .. result_error(config, payload)
  end
  return true
end

local function find_record(records, value_b64)
  for _, record in ipairs(records) do
    if type(record) == "table" and type(record.data_b64) == "table" then
      for _, value in ipairs(record.data_b64) do
        if value == value_b64 then
          return record
        end
      end
    end
  end
  return nil
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config, configErr = settings(ctx)
  if configErr then return nil, configErr end
  local challenge = lactssl.record.get(ctx)
  local zone, records, zoneErr = find_zone(config, challenge.fqdn)
  if zoneErr then return nil, zoneErr end
  local serial, serialErr = zone_serial(config, zone, records)
  if serialErr then return nil, serialErr end

  local value_b64 = lactssl.encoding.base64_encode(challenge.value)
  local existing = find_record(records, value_b64)

  if not existing then
    local body = {
      dname = challenge.fqdn,
      ttl = 300,
      record_type = "TXT",
      data = { challenge.value },
    }
    return update_zone(config, serial, zone, "add", lactssl.json.encode(body))
  end

  local values = {}
  for _, encoded in ipairs(existing.data_b64) do
    local value = lactssl.encoding.base64_decode(encoded)
    if value then values[#values + 1] = value end
  end
  values[#values + 1] = challenge.value
  local body = {
    dname = challenge.fqdn,
    ttl = 300,
    record_type = "TXT",
    data = values,
    line_index = existing.line_index,
  }
  return update_zone(config, serial, zone, "edit", lactssl.json.encode(body))
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config, configErr = settings(ctx)
  if configErr then return nil, configErr end
  local challenge = lactssl.record.get(ctx)
  local zone, records, zoneErr = find_zone(config, challenge.fqdn)
  if zoneErr then return nil, zoneErr end
  local serial, serialErr = zone_serial(config, zone, records)
  if serialErr then return nil, serialErr end

  local value_b64 = lactssl.encoding.base64_encode(challenge.value)
  local existing = find_record(records, value_b64)
  if not existing then return true end

  local values = {}
  for _, encoded in ipairs(existing.data_b64) do
    if encoded ~= value_b64 then
      local value = lactssl.encoding.base64_decode(encoded)
      if value then values[#values + 1] = value end
    end
  end

  if #values == 0 then
    return update_zone(config, serial, zone, "remove", tostring(existing.line_index))
  end

  local body = {
    dname = challenge.fqdn,
    ttl = 300,
    record_type = "TXT",
    data = values,
    line_index = existing.line_index,
  }
  return update_zone(config, serial, zone, "edit", lactssl.json.encode(body))
end

return plugin
