-- lactssl-plugin-files: {"i18n.json":"7c1f3e5750289c7abbeeb8186ee30232fefe069e0f25fa405e1342269d3fc435","plugin.json":"c27e01ead6573ad0febcb6462668cca89e6a90009df9aa04c792c6c3b56d02ca"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "iijdpf",
  name = "IIJ DNS Platform Service",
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
            key = "iij_dpf_api_endpoint",
            label = "API Endpoint",
            type = "text",
          },
          {
            key = "iij_dpf_api_token",
            label = "",
            label_key = "meta.field.api_token.label",
            secret = true,
            type = "password",
          },
          {
            key = "iij_dpf_dpm_service_code",
            label = "Dpm Service Code",
            type = "text",
          },
        },
        id = "iijdpf",
        name = "IIJ DNS Platform Service",
      },
    },
  },
}

local default_endpoint = "https://api.dns-platform.jp/dpf/v1"
local ttl = 300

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

local function endpoint(ctx)
  local value = lactssl.cfg.string(ctx.config or {}, "iij_dpf_api_endpoint", default_endpoint)
  value = string.gsub(lactssl.util.trim(value), "/+$", "")
  if value == "" then return default_endpoint end
  return value
end

local function check_credentials(ctx)
  local config = ctx.config or {}
  if lactssl.cfg.string(config, "iij_dpf_api_token", "") == "" then
    return nil, "iijdpf API token is required"
  end
  if lactssl.cfg.string(config, "iij_dpf_dpm_service_code", "") == "" then
    return nil, "iijdpf service code is required"
  end
  return true
end

local function api_request(ctx, method, path, query, payload)
  local token = lactssl.cfg.string(ctx.config or {}, "iij_dpf_api_token", "")
  if token == "" then return nil, "iijdpf API token is required" end

  local options = {
    method = method,
    url = endpoint(ctx) .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. token,
    },
    timeout_ms = 30000,
  }
  if query ~= nil then options.query = query end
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
    return nil, "iijdpf " .. action .. " returned invalid JSON"
  end
  return data
end

local function wait_job(ctx, request_id)
  if request_id == nil or request_id == "" then return true end

  for _ = 1, 30 do
    local response, err = api_request(ctx, "GET",
      "/jobs/" .. lactssl.encoding.url_path_escape(tostring(request_id)), nil, nil)
    if err then return nil, err end
    if response.status == 404 then return true end
    if not response.ok then
      return nil, "iijdpf read job failed: " .. describe(response)
    end
    local data, decodeErr = decode(response, "read job")
    if decodeErr then return nil, decodeErr end
    local job = data.result or data
    local status = lower(tostring(job.status or ""))
    if status == "failed" then
      return nil, "iijdpf job " .. tostring(request_id) .. " failed: "
        .. tostring(job.error_type or "") .. " " .. tostring(job.error_message or "")
    end
    if status ~= "running" then return true end
  end

  -- The host API has no sleep/backoff primitive. The record change has
  -- already been accepted, so let the propagation checks handle the rest.
  lactssl.log.warn("iijdpf job still running after polling: " .. tostring(request_id))
  return true
end

local function get_zone_id(ctx)
  local code = lactssl.cfg.string(ctx.config or {}, "iij_dpf_dpm_service_code", "")
  local response, err = api_request(ctx, "GET", "/zones", {
    ["_keywords_service_code[]"] = code,
    limit = "100",
    offset = "0",
  }, nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "iijdpf list zones failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list zones")
  if decodeErr then return nil, decodeErr end
  local items = data.results
  if type(items) ~= "table" then
    return nil, "iijdpf zone not found: " .. code
  end
  for _, zone in ipairs(items) do
    if tostring(zone.service_code or "") == code and zone.id ~= nil then
      return tostring(zone.id)
    end
  end
  return nil, "iijdpf zone not found: " .. code
end

local function list_records(ctx, zone_id, path)
  local response, err = api_request(ctx, "GET", path, {
    limit = "10000",
    offset = "0",
  }, nil)
  if err then return nil, err end
  if response.status == 404 then return {} end
  if not response.ok then
    return nil, "iijdpf list records failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list records")
  if decodeErr then return nil, decodeErr end
  local items = data.results
  if type(items) ~= "table" then return {} end
  return items
end

local function find_record(ctx, zone_id, fqdn)
  local paths = {
    "/zones/" .. lactssl.encoding.url_path_escape(zone_id) .. "/records/currents",
    "/zones/" .. lactssl.encoding.url_path_escape(zone_id) .. "/records",
  }
  for _, path in ipairs(paths) do
    local records, err = list_records(ctx, zone_id, path)
    if err then return nil, err end
    for _, record in ipairs(records) do
      if lower(tostring(record.name or "")) == lower(fqdn)
        and lower(tostring(record.rrtype or "")) == "txt" then
        return record
      end
    end
  end
  return nil
end

local function apply_zone(ctx, zone_id)
  local response, err = api_request(ctx, "POST",
    "/zones/" .. lactssl.encoding.url_path_escape(zone_id) .. "/changes",
    nil, { description = "ACME Processing" })
  if err then return nil, err end
  if not response.ok then
    return nil, "iijdpf apply zone failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "apply zone")
  if decodeErr then return nil, decodeErr end
  return wait_job(ctx, data.request_id)
end

local function rdata_values(record)
  local out = {}
  if type(record.rdata) == "table" then
    for _, item in ipairs(record.rdata) do
      if type(item) == "table" then
        out[#out + 1] = tostring(item.value or "")
      else
        out[#out + 1] = tostring(item)
      end
    end
  end
  return out
end

local function quoted(value)
  return '"' .. value .. '"'
end

local function same_value(left, right)
  return left == right or left == quoted(right) or quoted(left) == right
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)

  local zone_id, zoneErr = get_zone_id(ctx)
  if not zone_id then return nil, zoneErr end

  local record, findErr = find_record(ctx, zone_id, fqdn)
  if findErr then return nil, findErr end

  local rdata = {}
  local response, err
  if record then
    local existing = rdata_values(record)
    for _, value in ipairs(existing) do
      if same_value(value, challenge.value) then return true end
      rdata[#rdata + 1] = { value = value }
    end
    rdata[#rdata + 1] = { value = quoted(challenge.value) }

    response, err = api_request(ctx, "PUT",
      "/zones/" .. lactssl.encoding.url_path_escape(zone_id)
        .. "/records/" .. lactssl.encoding.url_path_escape(tostring(record.id)),
      nil, {
        ttl = tonumber(record.ttl) or ttl,
        rdata = rdata,
        description = record.description or "ACME",
      })
    if err then return nil, err end
    if not response.ok then
      return nil, "iijdpf update record failed: " .. describe(response)
    end
  else
    rdata[1] = { value = quoted(challenge.value) }
    response, err = api_request(ctx, "POST",
      "/zones/" .. lactssl.encoding.url_path_escape(zone_id) .. "/records",
      nil, {
        name = fqdn,
        ttl = ttl,
        rrtype = "TXT",
        rdata = rdata,
        description = "ACME",
      })
    if err then return nil, err end
    if not response.ok then
      return nil, "iijdpf create record failed: " .. describe(response)
    end
  end

  local data, decodeErr = decode(response, "write record")
  if decodeErr then return nil, decodeErr end
  local waitOk, waitErr = wait_job(ctx, data.request_id)
  if not waitOk then return nil, waitErr end

  return apply_zone(ctx, zone_id)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)

  local zone_id, zoneErr = get_zone_id(ctx)
  if not zone_id then
    local text = lower(tostring(zoneErr))
    if string.find(text, "zone not found", 1, true) then return true end
    return nil, zoneErr
  end

  local record, findErr = find_record(ctx, zone_id, fqdn)
  if findErr then return nil, findErr end
  if not record then return true end

  local kept = {}
  local removed = false
  for _, value in ipairs(rdata_values(record)) do
    if same_value(value, challenge.value) then
      removed = true
    else
      kept[#kept + 1] = { value = value }
    end
  end
  if not removed then return true end

  local response, err
  if #kept == 0 then
    response, err = api_request(ctx, "DELETE",
      "/zones/" .. lactssl.encoding.url_path_escape(zone_id)
        .. "/records/" .. lactssl.encoding.url_path_escape(tostring(record.id)),
      nil, nil)
    if err then return nil, err end
    if response.status ~= 404 and not response.ok then
      return nil, "iijdpf delete record failed: " .. describe(response)
    end
    local data, decodeErr = decode(response, "delete record")
    if decodeErr then return nil, decodeErr end
    local waitOk, waitErr = wait_job(ctx, data.request_id)
    if not waitOk then return nil, waitErr end
  else
    response, err = api_request(ctx, "PUT",
      "/zones/" .. lactssl.encoding.url_path_escape(zone_id)
        .. "/records/" .. lactssl.encoding.url_path_escape(tostring(record.id)),
      nil, {
        ttl = tonumber(record.ttl) or ttl,
        rdata = kept,
        description = record.description or "ACME",
      })
    if err then return nil, err end
    if not response.ok then
      return nil, "iijdpf update record failed: " .. describe(response)
    end
    local data, decodeErr = decode(response, "update record")
    if decodeErr then return nil, decodeErr end
    local waitOk, waitErr = wait_job(ctx, data.request_id)
    if not waitOk then return nil, waitErr end
  end

  return apply_zone(ctx, zone_id)
end

return plugin
