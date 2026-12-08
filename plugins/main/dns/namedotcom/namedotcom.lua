-- lactssl-plugin-files: {"i18n.json":"61c15335b89eb3a8d4ed37e5b57a5a1889d4cdd37a3181fef514d4117e04b0bb","plugin.json":"d07961f90003b733ade9079add867a30b77f9fb1a1c35cf2bc994ecd24eca233"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "namedotcom",
  name = "Name.com",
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
            key = "namecom_username",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "namecom_api_token",
            label = "",
            label_key = "meta.field.api_token.label",
            secret = true,
            type = "password",
          },
          {
            key = "namecom_server",
            label = "Server",
            type = "text",
          },
        },
        id = "namedotcom",
        name = "Name.com",
      },
    },
  },
}

local default_server = "https://api.name.com"
local ttl = 300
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

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(text, 300)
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

local function subdomain(fqdn, zone)
  local name = lower(unfqdn(fqdn))
  local target = lower(unfqdn(zone))
  if name == target then
    return nil, "no subdomain because the domain and the zone are identical: " .. name
  end
  local suffix = "." .. target
  if string.sub(name, -#suffix) ~= suffix then
    return nil, name .. " is not a subdomain of " .. target
  end
  return string.sub(name, 1, #name - #suffix)
end

local function server_of(ctx)
  local server = lactssl.cfg.string(ctx.config or {}, "namecom_server", default_server)
  server = string.gsub(lactssl.util.trim(server), "/+$", "")
  if server == "" then server = default_server end
  return server
end

local function check_credentials(ctx)
  local config = ctx.config or {}
  if lactssl.cfg.string(config, "namecom_username", "") == "" then
    return nil, "namedotcom username is required"
  end
  if lactssl.cfg.string(config, "namecom_api_token", "") == "" then
    return nil, "namedotcom API token is required"
  end
  return true
end

local function call(ctx, method, path, payload)
  local config = ctx.config or {}
  local username = lactssl.cfg.string(config, "namecom_username", "")
  local token = lactssl.cfg.string(config, "namecom_api_token", "")
  if username == "" then return nil, "namedotcom username is required" end
  if token == "" then return nil, "namedotcom API token is required" end

  local options = {
    method = method,
    url = server_of(ctx) .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = lactssl.util.basic_auth(username, token),
    },
    timeout_ms = 30000,
  }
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
    return nil, "namedotcom " .. action .. " returned invalid JSON"
  end
  return data
end

local function api_error(data, response)
  if type(data) == "table" then
    local message = tostring(data.message or "")
    local details = tostring(data.details or "")
    if message ~= "" and details ~= "" then return message .. ": " .. details end
    if message ~= "" then return message end
  end
  return describe(response)
end

local function get_records(ctx, domain)
  local records = {}
  local page = 1
  for _ = 1, 100 do
    local path = "/v4/domains/" .. lactssl.encoding.url_path_escape(domain) .. "/records"
    if page > 1 then path = path .. "?page=" .. tostring(page) .. "&perPage=1000" end
    local response, err = call(ctx, "GET", path, nil)
    if err then return nil, err end
    local data, decodeErr = decode(response, "list records")
    if decodeErr then return nil, decodeErr end
    if not response.ok then
      return nil, "namedotcom list records failed: " .. api_error(data, response)
    end
    if type(data.records) == "table" then
      for _, record in ipairs(data.records) do records[#records + 1] = record end
    end
    local nextPage = tonumber(data.nextPage or 0) or 0
    if nextPage <= 0 or nextPage == page then break end
    page = nextPage
  end
  return records
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local domain = find_zone(fqdn)

  local response, err = call(ctx, "GET", "/v4/domains/" .. lactssl.encoding.url_path_escape(domain), nil)
  if err then return nil, err end
  local details, decodeErr = decode(response, "get domain")
  if decodeErr then return nil, decodeErr end
  if not response.ok then
    return nil, "namedotcom API call failed: " .. api_error(details, response)
  end

  local domainName = unfqdn(tostring(details.domainName or domain))
  local host, subErr = subdomain(fqdn, domainName)
  if not host then return nil, "namedotcom: " .. subErr end

  local createResponse, createErr = call(ctx, "POST",
    "/v4/domains/" .. lactssl.encoding.url_path_escape(domain) .. "/records", {
      domainName = domainName,
      host = host,
      type = "TXT",
      ttl = ttl,
      answer = challenge.value,
    })
  if createErr then return nil, createErr end
  local created, createDecodeErr = decode(createResponse, "create record")
  if createDecodeErr then return nil, createDecodeErr end
  if not createResponse.ok then
    return nil, "namedotcom create record failed: " .. api_error(created, createResponse)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local domain = find_zone(fqdn)

  local records, err = get_records(ctx, domain)
  if not records then return nil, err end

  for _, record in ipairs(records) do
    local recordFqdn = lower(unfqdn(tostring(record.fqdn or "")))
    local answer = tostring(record.answer or "")
    if recordFqdn == fqdn
      and string.upper(tostring(record.type or "")) == "TXT"
      and answer == challenge.value
      and record.id ~= nil then
      local response, deleteErr = call(ctx, "DELETE",
        "/v4/domains/" .. lactssl.encoding.url_path_escape(domain)
          .. "/records/" .. lactssl.encoding.url_path_escape(tostring(record.id)), {
          domainName = domain,
          id = record.id,
        })
      if deleteErr then return nil, deleteErr end
      if response.status ~= 404 and not response.ok then
        local data = decode(response, "delete record")
        return nil, "namedotcom delete record failed: " .. api_error(data, response)
      end
    end
  end
  return true
end

return plugin
