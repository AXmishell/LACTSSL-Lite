-- lactssl-plugin-files: {"i18n.json":"a8151b7140a2081752563de29f5aa87253b9cf52af165da2eae11123430fae7f","plugin.json":"bae54e33ca7c3db0afa03176db3c374845d6211930bcdaab403c87c0bf0e6e1b"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "timewebcloud",
  name = "Timeweb Cloud",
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
            key = "timewebcloud_auth_token",
            label = "Timewebcloud Auth Token",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "timewebcloud",
        name = "Timeweb Cloud",
      },
    },
  },
}

local BASE_URL = "https://api.timeweb.cloud/api"

local function trim(value) return lactssl.util.trim(tostring(value or "")) end

local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end

local function segment(value) return lactssl.encoding.url_path_escape(tostring(value)) end

local function describe(response)
  return "HTTP " .. tostring((response and response.status) or 0) .. " "
    .. lactssl.util.truncate_utf8(trim((response and response.body) or ""), 300)
end

local function headers(token)
  return {
    ["Authorization"] = "Bearer " .. token,
    ["Accept"] = "application/json",
    ["Content-Type"] = "application/json",
  }
end

local function records_path(fqdn)
  return BASE_URL .. "/v2/domains/" .. segment(strip_dot(fqdn)) .. "/dns-records"
end

local function record_value(record)
  local data = record and record.data
  if type(data) ~= "table" then return nil end
  if type(data.value) == "string" then return data.value end
  return nil
end

local function list_records(token, fqdn)
  local records = {}
  for page = 1, 20 do
    local offset = (page - 1) * 100
    local response, err = lactssl.http.request({
      method = "GET",
      url = records_path(fqdn),
      query = { limit = "100", offset = tostring(offset) },
      headers = headers(token),
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if response.status == 404 then return records end
    if not response.ok then return nil, "timewebcloud list records failed: " .. describe(response) end
    local data = lactssl.json.decode(trim(response.body))
    if type(data) ~= "table" then return nil, "timewebcloud records response is invalid" end
    local items = data.dns_records or data.dnsRecords
    if type(items) ~= "table" then return records end
    for _, record in ipairs(items) do records[#records + 1] = record end
    if #items < 100 then return records end
  end
  return records
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local token = lactssl.cfg.string(ctx.config or {}, "timewebcloud_auth_token", "")
  if token == "" then return nil, "timewebcloud auth token is required" end

  local challenge = lactssl.record.get(ctx)

  local records, listErr = list_records(token, challenge.fqdn)
  if not records then return nil, listErr end
  for _, record in ipairs(records) do
    if trim(record.type) == "TXT" and record_value(record) == challenge.value then
      lactssl.log.debug("timewebcloud: TXT record already present for " .. challenge.fqdn)
      return true
    end
  end

  local response, err = lactssl.http.request({
    method = "POST",
    url = records_path(challenge.fqdn),
    headers = headers(token),
    json = { type = "TXT", value = challenge.value },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "timewebcloud create record failed: " .. describe(response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local token = lactssl.cfg.string(ctx.config or {}, "timewebcloud_auth_token", "")
  if token == "" then return nil, "timewebcloud auth token is required" end

  local challenge = lactssl.record.get(ctx)
  local records, listErr = list_records(token, challenge.fqdn)
  if not records then
    lactssl.log.debug("timewebcloud: skip cleanup, cannot list records: " .. tostring(listErr))
    return true
  end

  local deleted = 0
  for _, record in ipairs(records) do
    if trim(record.type) == "TXT" and record_value(record) == challenge.value and record.id then
      local response, err = lactssl.http.request({
        method = "DELETE",
        url = records_path(challenge.fqdn) .. "/" .. segment(record.id),
        headers = headers(token),
        timeout_ms = 30000,
      })
      if err then return nil, err end
      if not response.ok and response.status ~= 404 then
        return nil, "timewebcloud delete record failed: " .. describe(response)
      end
      deleted = deleted + 1
    end
  end
  if deleted == 0 then
    lactssl.log.debug("timewebcloud: no matching TXT record for " .. challenge.fqdn)
  end
  return true
end

return plugin
