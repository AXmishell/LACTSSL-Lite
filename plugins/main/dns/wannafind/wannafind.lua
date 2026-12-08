-- lactssl-plugin-files: {"i18n.json":"c3e42fe54880f9d3cd7ab732703317186f74c5bc0418794e7e30c107f5831466","plugin.json":"f4fb4b96ad52cbfa51062440cfb68c8a07eabd8e62c45fb385196b2bc20d3d65"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "wannafind",
  name = "Wannafind",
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
            key = "wannafind_client_id",
            label = "Client ID",
            required = true,
            type = "text",
          },
          {
            key = "wannafind_client_secret",
            label = "Client secret",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "wannafind",
        name = "Wannafind",
      },
    },
  },
}

local BASE_URL = "https://api.wannafind.dk"
local TOKEN_URL = "https://apiauth.dk.team.blue/realms/wannafind/protocol/openid-connect/token"
local TTL = 120
local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://cloudflare-dns.com/dns-query",
}
local SECOND_LEVEL = {
  ["co.uk"] = true, ["org.uk"] = true, ["me.uk"] = true,
  ["com.au"] = true, ["net.au"] = true, ["org.au"] = true,
  ["co.jp"] = true, ["co.nz"] = true, ["co.za"] = true,
  ["com.cn"] = true, ["net.cn"] = true, ["org.cn"] = true,
  ["com.hk"] = true, ["com.tw"] = true, ["co.kr"] = true,
  ["com.sg"] = true, ["com.br"] = true, ["com.mx"] = true,
}

local cached_token = nil

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function lower(value)
  return string.lower(strip_dot(value))
end

local function describe(response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return body
end

local function decode(response, action)
  if response == nil or response.body == nil or trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "wannafind " .. action .. " returned invalid JSON"
  end
  return data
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
          local owner = lower(record.name)
          if owner ~= "" then return owner end
        end
      end
    end
  end
  return nil
end

local function lookup_soa(name)
  for _, endpoint in ipairs(DOH_URLS) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = endpoint,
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

local function zone_is_suffix(zone, fqdn)
  return zone ~= "" and (zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone))
end

local function guessed_zone(fqdn)
  local labels = labels_of(lower(fqdn))
  if #labels <= 2 then return table.concat(labels, ".") end
  local last_two = labels[#labels - 1] .. "." .. labels[#labels]
  if SECOND_LEVEL[last_two] and #labels >= 3 then
    return labels[#labels - 2] .. "." .. last_two
  end
  return last_two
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
  local cfg = (ctx and ctx.config) or {}
  local client_id = trim(lactssl.cfg.string(cfg, "wannafind_client_id", ""))
  local client_secret = trim(lactssl.cfg.string(cfg, "wannafind_client_secret", ""))
  if client_id == "" or client_secret == "" then
    return nil, "wannafind missing client ID or client secret"
  end
  return { client_id = client_id, client_secret = client_secret }
end

local function access_token(ctx)
  if cached_token and cached_token ~= "" then return cached_token end

  local cred, err = credentials(ctx)
  if not cred then return nil, err end

  local response, requestErr = lactssl.http.request({
    method = "POST",
    url = TOKEN_URL,
    headers = { ["Accept"] = "application/json" },
    form = {
      grant_type = "client_credentials",
      client_id = cred.client_id,
      client_secret = cred.client_secret,
      scope = "dns",
    },
    timeout_ms = 30000,
  })
  if requestErr then return nil, requestErr end
  if not response.ok then
    return nil, "wannafind token request failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "token request")
  if not data then return nil, decodeErr end
  if trim(data.access_token or "") == "" then
    return nil, "wannafind token response returned no access_token"
  end
  cached_token = trim(data.access_token)
  return cached_token
end

local function call(ctx, method, path, query, payload)
  local token, err = access_token(ctx)
  if not token then return nil, err end

  local options = {
    method = method,
    url = BASE_URL .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. token,
    },
    timeout_ms = 30000,
  }
  if query ~= nil then options.query = query end
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function records_path(zone)
  return "/dns/v2/Domains/" .. lactssl.encoding.url_path_escape(zone) .. "/Records"
end

local function unquote(value)
  return (string.gsub(trim(value), '^"(.*)"$', "%1"))
end

local function list_txt_records(ctx, zone, name)
  local response, err = call(ctx, "GET", records_path(zone), {
    name = name,
    type = "TXT",
  }, nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "wannafind list records failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list records")
  if not data then return nil, decodeErr end
  local list = data
  if type(data.data) == "table" then list = data.data end
  if type(list) ~= "table" then return {} end
  return list
end

local function matches(record, fqdn, value)
  return type(record) == "table"
    and string.upper(tostring(record.type or "")) == "TXT"
    and lower(record.name or "") == fqdn
    and (tostring(record.data or "") == value or unquote(record.data or "") == value)
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)

  local records, listErr = list_txt_records(ctx, zone, fqdn)
  if records then
    for _, record in ipairs(records) do
      if matches(record, fqdn, challenge.value) then return true end
    end
  elseif listErr then
    lactssl.log.debug("wannafind: list records before create failed: " .. listErr)
  end

  local response, err = call(ctx, "POST", records_path(zone), nil, {
    name = fqdn,
    type = "TXT",
    ttl = TTL,
    data = challenge.value,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "wannafind create record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)

  local records, listErr = list_txt_records(ctx, zone, fqdn)
  if not records then
    if string.find(listErr or "", "HTTP 404", 1, true) then return true end
    return nil, listErr
  end

  for _, record in ipairs(records) do
    if matches(record, fqdn, challenge.value) and record.id ~= nil then
      local response, err = call(ctx, "DELETE",
        records_path(zone) .. "/" .. lactssl.encoding.url_path_escape(tostring(record.id)), nil, nil)
      if err then return nil, err end
      if response.status ~= 404 and not response.ok then
        return nil, "wannafind delete record failed: " .. describe(response)
      end
    end
  end
  return true
end

return plugin
