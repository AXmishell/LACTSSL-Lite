-- lactssl-plugin-files: {"i18n.json":"f3bd1d3b6e733370a2e76735ea6ac5530c07b02e96df723b16b8c6e9e6c65502","plugin.json":"60d2c6235d9bf88a286c77c6884cb44103db1eef4ca265cc2710e335fe8a60cf"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "variomedia",
  name = "Variomedia DNS",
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
            key = "variomedia_api_token",
            label = "",
            label_key = "meta.field.api_token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "variomedia",
        name = "Variomedia DNS",
      },
    },
  },
}

local BASE_URL = "https://api.variomedia.de"
local TTL = 300

local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://dns.google/resolve",
  "https://cloudflare-dns.com/dns-query",
}

local function trim(value) return lactssl.util.trim(tostring(value or "")) end

local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end

local function segment(value) return lactssl.encoding.url_path_escape(tostring(value)) end

local function describe(response)
  return "HTTP " .. tostring((response and response.status) or 0) .. " "
    .. lactssl.util.truncate_utf8(trim((response and response.body) or ""), 300)
end

local function headers(token, hasBody)
  local result = {
    ["Authorization"] = "token " .. token,
    ["Accept"] = "application/vnd.variomedia.v1+json",
  }
  if hasBody then result["Content-Type"] = "application/vnd.api+json" end
  return result
end

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function suffix_ok(zone, name)
  return zone == name or lactssl.util.has_suffix(name, "." .. zone)
end

local function soa_name(data)
  for _, key in ipairs({ "Answer", "Authority" }) do
    local records = data[key]
    if type(records) == "table" then
      for _, record in ipairs(records) do
        if tonumber(record.type) == 6 and type(record.name) == "string" then
          return strip_dot(record.name)
        end
      end
    end
  end
  return nil
end

local function lookup_soa(name)
  for _, url in ipairs(DOH_URLS) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = url,
      query = { name = name, type = "SOA" },
      headers = { ["Accept"] = "application/dns-json" },
      timeout_ms = 8000,
    })
    if not err and response.ok then
      local data = lactssl.json.decode(response.body)
      if type(data) == "table" then
        local owner = soa_name(data)
        if owner and owner ~= "" then return owner end
      end
    end
  end
  return nil
end

local function find_zone(fqdn)
  local name = strip_dot(fqdn)
  local owner = lookup_soa(name)
  if owner and suffix_ok(owner, name) then return owner end
  local labels = labels_of(name)
  for index = 2, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    owner = lookup_soa(candidate)
    if owner and suffix_ok(owner, candidate) then return owner end
  end
  if #labels >= 2 then
    return table.concat(labels, ".", #labels - 1, #labels)
  end
  return nil, "variomedia: could not determine DNS zone for " .. name
end

local function relative_name(fqdn, zone)
  local name = strip_dot(fqdn)
  if name == zone then return "" end
  if lactssl.util.has_suffix(name, "." .. zone) then
    return string.sub(name, 1, #name - #zone - 1)
  end
  return name
end

local function list_records(token, zone)
  local records = {}
  for page = 1, 10 do
    local response, err = lactssl.http.request({
      method = "GET",
      url = BASE_URL .. "/dns-records",
      query = {
        ["filter[domain]"] = zone,
        ["filter[record_type]"] = "TXT",
        ["page[size]"] = "100",
        ["page[number]"] = tostring(page),
      },
      headers = headers(token, false),
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if response.status == 404 then return records end
    if not response.ok then return nil, "variomedia list records failed: " .. describe(response) end
    local data = lactssl.json.decode(trim(response.body))
    if type(data) ~= "table" or type(data.data) ~= "table" then return records end
    for _, record in ipairs(data.data) do records[#records + 1] = record end
    if #data.data < 100 then return records end
  end
  return records
end

local function attributes(record)
  if type(record) == "table" and type(record.attributes) == "table" then return record.attributes end
  return nil
end

local function wait_job(token, jobID)
  if not jobID then return true end
  for _ = 1, 3 do
    local response, err = lactssl.http.request({
      method = "GET",
      url = BASE_URL .. "/queue-jobs/" .. segment(jobID),
      headers = headers(token, false),
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if response.ok then
      local data = lactssl.json.decode(trim(response.body))
      local attrs = data and type(data) == "table" and attributes(data.data)
      local status = attrs and attrs.status
      if status == "done" then return true end
      if status == "failed" or status == "error" then
        return nil, "variomedia job " .. tostring(jobID) .. " failed: " .. tostring(status)
      end
    end
  end
  lactssl.log.debug("variomedia: job " .. tostring(jobID) .. " not finished yet")
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local token = lactssl.cfg.string(ctx.config or {}, "variomedia_api_token", "")
  if token == "" then return nil, "variomedia api token is required" end

  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then return nil, zoneErr end

  local name = relative_name(challenge.fqdn, zone)
  local records, listErr = list_records(token, zone)
  if not records then return nil, listErr end
  for _, record in ipairs(records) do
    local attrs = attributes(record)
    if attrs and attrs.name == name and attrs.data == challenge.value then
      lactssl.log.debug("variomedia: TXT record already present for " .. challenge.fqdn)
      return true
    end
  end

  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE_URL .. "/dns-records",
    headers = headers(token, true),
    json = {
      data = {
        type = "dns-record",
        attributes = {
          record_type = "TXT",
          name = name,
          domain = zone,
          data = challenge.value,
          ttl = TTL,
        },
      },
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "variomedia create record failed: " .. describe(response) end

  local data = lactssl.json.decode(trim(response.body))
  local jobID = data and type(data) == "table" and type(data.data) == "table" and data.data.id or nil
  return wait_job(token, jobID)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local token = lactssl.cfg.string(ctx.config or {}, "variomedia_api_token", "")
  if token == "" then return nil, "variomedia api token is required" end

  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then
    lactssl.log.debug("variomedia: skip cleanup, cannot determine zone: " .. tostring(zoneErr))
    return true
  end

  local name = relative_name(challenge.fqdn, zone)
  local records, listErr = list_records(token, zone)
  if not records then
    lactssl.log.debug("variomedia: skip cleanup, cannot list records: " .. tostring(listErr))
    return true
  end

  local deleted = 0
  for _, record in ipairs(records) do
    local attrs = attributes(record)
    if attrs and attrs.name == name and attrs.data == challenge.value and record.id then
      local response, err = lactssl.http.request({
        method = "DELETE",
        url = BASE_URL .. "/dns-records/" .. segment(record.id),
        headers = headers(token, false),
        timeout_ms = 30000,
      })
      if err then return nil, err end
      if not response.ok and response.status ~= 404 then
        return nil, "variomedia delete record failed: " .. describe(response)
      end
      deleted = deleted + 1
    end
  end
  if deleted == 0 then
    lactssl.log.debug("variomedia: no matching TXT record for " .. challenge.fqdn)
  end
  return true
end

return plugin
