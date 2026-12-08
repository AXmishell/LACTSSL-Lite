-- lactssl-plugin-files: {"i18n.json":"dc1193ba45eb467fb7432130b89a57e7ef23f7e32623d8ae9f8a49d380bfb502","plugin.json":"8e959107d421093a7c6d709e21d3454774a8572af1b1e4ffecd0b57589e7193a"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "scannet",
  name = "ScanNet",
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
            key = "scannet_client_id",
            label = "Client ID",
            required = true,
            type = "text",
          },
          {
            key = "scannet_client_secret",
            label = "Client secret",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "scannet",
        name = "ScanNet",
      },
    },
  },
}

local base_url = "https://api.scannet.dk"
local token_url = "https://apiauth.dk.team.blue/realms/scannet/protocol/openid-connect/token"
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

local function credentials(ctx)
  local cfg = ctx.config or {}
  local clientID = lactssl.cfg.string(cfg, "scannet_client_id", "")
  local clientSecret = lactssl.cfg.string(cfg, "scannet_client_secret", "")
  if clientID == "" or clientSecret == "" then
    return nil, "scannet client id and client secret are required"
  end
  return clientID, clientSecret
end

-- access_token 通过 OAuth2 client_credentials 获取（scope=dns）。
local function access_token(ctx)
  local clientID, clientSecret = credentials(ctx)
  if not clientID then return nil, clientSecret end

  local response, err = lactssl.http.request({
    method = "POST",
    url = token_url,
    form = {
      grant_type = "client_credentials",
      scope = "dns",
      client_id = clientID,
      client_secret = clientSecret,
    },
    headers = { ["Accept"] = "application/json" },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "scannet token request failed: " .. describe(response)
  end

  local data = lactssl.json.decode(response.body or "")
  if type(data) ~= "table" or tostring(data.access_token or "") == "" then
    return nil, "scannet token request returned no access_token"
  end
  return tostring(data.access_token)
end

local function call(ctx, token, method, path, options)
  local request = {
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. token,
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
  return "/dns/v2/Domains/" .. lactssl.encoding.url_path_escape(zone) .. "/Records"
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local clientID, credErr = credentials(ctx)
  if not clientID then return nil, credErr end

  local token, tokenErr = access_token(ctx)
  if not token then return nil, tokenErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)

  local response, err = call(ctx, token, "POST", records_url(zone), {
    json = {
      name = fqdn,
      type = "TXT",
      ttl = ttl,
      data = challenge.value,
    },
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "scannet add record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local clientID, credErr = credentials(ctx)
  if not clientID then return nil, credErr end

  local token, tokenErr = access_token(ctx)
  if not token then return nil, tokenErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)

  local listResponse, err = call(ctx, token, "GET", records_url(zone), {
    query = { name = fqdn, type = "TXT" },
  })
  if err then return nil, err end
  if listResponse.status == 404 then return true end
  if not listResponse.ok then
    return nil, "scannet list records failed: " .. describe(listResponse)
  end

  local records = lactssl.json.decode(listResponse.body or "")
  if type(records) ~= "table" then return true end
  if type(records.records) == "table" then records = records.records end

  local quoted = '"' .. challenge.value .. '"'
  for _, record in ipairs(records) do
    if type(record) == "table"
      and string.upper(tostring(record.type or "")) == "TXT"
      and lower(unfqdn(tostring(record.name or ""))) == fqdn
      and (tostring(record.data or "") == challenge.value or tostring(record.data or "") == quoted)
      and record.id ~= nil then
      local deleteResponse, deleteErr = call(ctx, token, "DELETE",
        records_url(zone) .. "/" .. lactssl.encoding.url_path_escape(tostring(record.id)), nil)
      if deleteErr then return nil, deleteErr end
      if deleteResponse.status ~= 404 and not deleteResponse.ok then
        return nil, "scannet delete record failed: " .. describe(deleteResponse)
      end
    end
  end
  return true
end

return plugin
