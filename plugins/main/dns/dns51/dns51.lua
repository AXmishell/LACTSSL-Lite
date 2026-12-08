-- lactssl-plugin-files: {"i18n.json":"39fd34584fcca6ff07928481cc49e3be78471aae01a0b2f6e84445b40bda8c1e","plugin.json":"26ab8568a3b76039a3ea3f8f65c08cbad07852a34649703d538f7a337120d488"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "dns51",
  name = "51DNS",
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
            key = "dns51_api_key",
            label = "API key",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "dns51_api_secret",
            label = "API secret",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "dns51",
        name = "51DNS",
      },
    },
  },
}

local BASE_URL = "https://www.51dns.com/api"
local TTL = 120

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return string.gsub(trim(value), "%.$", "")
end

local function fail(prefix, response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  return nil, prefix .. ": HTTP " .. tostring(response and response.status or 0) .. " " .. body
end

local function signed_request(api_key, api_secret, path, params)
  local payload = {}
  for key, value in pairs(params or {}) do payload[key] = value end
  payload.apiKey = api_key
  payload.timestamp = tostring(lactssl.time.now())

  local encoded = lactssl.encoding.form_encode(payload)
  local signing_text, decodeErr = lactssl.encoding.url_decode(encoded)
  if not signing_text then return nil, "dns51 signature encoding failed: " .. tostring(decodeErr) end
  payload.hash = lactssl.crypto.md5(signing_text .. api_secret)

  local body = {}
  for key, value in pairs(payload) do
    if type(value) == "number" and value == math.floor(value) then
      body[key] = string.format("%.0f", value)
    else
      body[key] = tostring(value)
    end
  end

  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE_URL .. path,
    headers = { ["Accept"] = "application/json", ["Content-Type"] = "application/json" },
    json = body,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return fail("dns51 request failed", response) end

  local data, jsonErr = lactssl.json.decode(response.body)
  if jsonErr then return nil, "dns51 response is invalid: " .. tostring(jsonErr) end
  if type(data) ~= "table" then return nil, "dns51 response is invalid" end
  if tonumber(data.code) ~= nil and tonumber(data.code) ~= 0 then
    return nil, "dns51 API error " .. tostring(data.code) .. ": " .. tostring(data.message or "")
  end
  return data.data
end

local function find_zone(api_key, api_secret, fqdn)
  local lower_fqdn = string.lower(fqdn)
  local best_id
  local best_name
  local best_len = -1
  local page = 1
  while page <= 20 do
    local data, err = signed_request(api_key, api_secret, "/domain/list", { page = page, pageSize = 100 })
    if err then return nil, err end
    if type(data) ~= "table" or type(data.data) ~= "table" then
      return nil, "dns51 domain list is invalid"
    end

    for _, domain in ipairs(data.data) do
      local name = strip_dot(domain.domains or "")
      local lower_name = string.lower(name)
      if lower_name ~= "" and (lower_fqdn == lower_name
        or lactssl.util.has_suffix(lower_fqdn, "." .. lower_name)) then
        if #lower_name > best_len then
          best_id = domain.domainID
          best_name = name
          best_len = #lower_name
        end
      end
    end

    local page_count = tonumber(data.pageCount)
    if page_count and page >= page_count then break end
    if not page_count and #data.data < 100 then break end
    if #data.data == 0 then break end
    page = page + 1
  end
  return best_id, best_name
end

local function relative_name(fqdn, zone)
  if fqdn == zone then return "" end
  return string.sub(fqdn, 1, #fqdn - #zone - 1)
end

local function list_records(api_key, api_secret, domain_id)
  local records = {}
  local page = 1
  while page <= 20 do
    local data, err = signed_request(api_key, api_secret, "/record/list", {
      domainID = domain_id,
      page = page,
      pageSize = 100,
    })
    if err then return nil, err end
    if type(data) ~= "table" or type(data.data) ~= "table" then
      return nil, "dns51 record list is invalid"
    end

    for _, record in ipairs(data.data) do records[#records + 1] = record end
    local page_count = tonumber(data.pageCount)
    if page_count and page >= page_count then break end
    if not page_count and #data.data < 100 then break end
    if #data.data == 0 then break end
    page = page + 1
  end
  return records
end

local function update(ctx, cleanup)
  local api_key = lactssl.cfg.string(ctx.config or {}, "dns51_api_key", "")
  local api_secret = lactssl.cfg.string(ctx.config or {}, "dns51_api_secret", "")
  if api_key == "" or api_secret == "" then return nil, "dns51 api key and api secret are required" end

  local challenge = lactssl.record.get(ctx)
  local fqdn = strip_dot(challenge.fqdn)
  local domain_id, zone = find_zone(api_key, api_secret, fqdn)
  if not domain_id then return nil, zone or ("dns51 zone not found for " .. fqdn) end

  local hostname = relative_name(fqdn, zone)

  if not cleanup then
    local data, err = signed_request(api_key, api_secret, "/record/create", {
      domainID = domain_id,
      type = "TXT",
      host = hostname,
      value = challenge.value,
      ttl = TTL,
      remark = "Created by LACTSSL-Lite",
    })
    if err then return nil, err end
    if type(data) ~= "table" or data.recordID == nil then
      return nil, "dns51 create record response did not contain recordID"
    end
    return true
  end

  local records, listErr = list_records(api_key, api_secret, domain_id)
  if not records then return nil, listErr end
  for _, record in ipairs(records) do
    local record_host = strip_dot(record.record or "")
    local value = tostring(record.value or "")
    if record.type == "TXT" and (record_host == hostname or record_host == fqdn)
      and (value == challenge.value or value == '"' .. challenge.value .. '"') then
      local _, deleteErr = signed_request(api_key, api_secret, "/record/remove", {
        domainID = domain_id,
        recordID = record.recordID,
      })
      if deleteErr then return nil, deleteErr end
      return true
    end
  end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return update(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return update(ctx, true) end

return plugin
