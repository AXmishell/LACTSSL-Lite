-- lactssl-plugin-files: {"i18n.json":"b1858eb95152ab4e0a4abead50a6d4028fc83bf906ff8f5e09e2b20f77cea338","plugin.json":"0b93022ad57b80268bc8d9e7ef85742ae2cf1ff6fd315ebff0f44a3fc1def4ae"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "safedns",
  name = "ANS SafeDNS",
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
            key = "safedns_auth_token",
            label = "Safedns Auth Token",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "safedns",
        name = "ANS SafeDNS",
      },
    },
  },
}

local base_url = "https://api.ukfast.io/safedns/v1"
local ttl = 120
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

local function unfqdn(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function labels_of(name)
  local labels = {}
  for label in string.gmatch(name, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(text, 300)
end

local function soa_name(data)
  for _, key in ipairs({ "Answer", "Authority" }) do
    local records = data[key]
    if type(records) == "table" then
      for _, record in ipairs(records) do
        if tonumber(record.type or 0) == 6 and record.name then
          local owner = lower(unfqdn(tostring(record.name)))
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
  local labels = labels_of(lower(unfqdn(fqdn)))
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

local function auth_token(ctx)
  return lactssl.cfg.string(ctx.config or {}, "safedns_auth_token", "")
end

local function call(ctx, method, path, options)
  local token = auth_token(ctx)
  if token == "" then return nil, "safedns auth token is required" end

  local request = {
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = token,
    },
    timeout_ms = 30000,
  }
  if options then
    if options.query then request.query = options.query end
    if options.json then
      request.headers["Content-Type"] = "application/json"
      request.json = options.json
    end
  end
  return lactssl.http.request(request)
end

local function records_url(zone)
  return "/zones/" .. lactssl.encoding.url_path_escape(zone) .. "/records"
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if auth_token(ctx) == "" then return nil, "safedns auth token is required" end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)

  local response, err = call(ctx, "POST", records_url(zone), {
    json = {
      name = fqdn,
      type = "TXT",
      content = '"' .. challenge.value .. '"',
      ttl = ttl,
    },
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "safedns add record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if auth_token(ctx) == "" then return nil, "safedns auth token is required" end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)

  local listResponse, err = call(ctx, "GET", records_url(zone), {
    query = { name = fqdn, type = "TXT", per_page = "100" },
  })
  if err then return nil, err end
  if listResponse.status == 404 then return true end
  if not listResponse.ok then
    return nil, "safedns list records failed: " .. describe(listResponse)
  end

  local data = lactssl.json.decode(listResponse.body or "")
  if type(data) ~= "table" then return true end
  local records = data.data
  if type(records) ~= "table" then records = data end
  if type(records) ~= "table" then return true end

  local quoted = '"' .. challenge.value .. '"'
  for _, record in ipairs(records) do
    if type(record) == "table"
      and string.upper(tostring(record.type or "")) == "TXT"
      and lower(unfqdn(tostring(record.name or ""))) == fqdn
      and (tostring(record.content or "") == quoted or tostring(record.content or "") == challenge.value)
      and record.id ~= nil then
      local deleteResponse, deleteErr = call(ctx, "DELETE",
        records_url(zone) .. "/" .. lactssl.encoding.url_path_escape(tostring(record.id)), nil)
      if deleteErr then return nil, deleteErr end
      if deleteResponse.status ~= 404 and not deleteResponse.ok then
        return nil, "safedns delete record failed: " .. describe(deleteResponse)
      end
    end
  end
  return true
end

return plugin
