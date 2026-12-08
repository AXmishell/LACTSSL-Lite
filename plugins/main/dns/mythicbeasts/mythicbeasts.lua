-- lactssl-plugin-files: {"i18n.json":"f29536f135c1e439549ff2cc5e22887bf584c26dddbeb8d9d0f330ec7dae4b8e","plugin.json":"c61f43c4dfeff2d8b275cea7879af99d16a764c312601c77a9b2b228189abf3a"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "mythicbeasts",
  name = "MythicBeasts",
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
            key = "mythicbeasts_api_endpoint",
            label = "API Endpoint",
            type = "text",
          },
          {
            key = "mythicbeasts_auth_api_endpoint",
            label = "Auth API Endpoint",
            type = "text",
          },
          {
            key = "mythicbeasts_username",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "mythicbeasts_password",
            label = "",
            label_key = "meta.field.password.label",
            secret = true,
            type = "password",
          },
        },
        id = "mythicbeasts",
        name = "MythicBeasts",
      },
    },
  },
}

local default_api = "https://api.mythic-beasts.com/dns/v2"
local default_auth = "https://auth.mythic-beasts.com/login"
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

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(text, 300)
end

local function endpoint(ctx, key, fallback)
  local value = lactssl.cfg.string(ctx.config or {}, key, fallback)
  value = string.gsub(lactssl.util.trim(value), "/+$", "")
  if value == "" then return fallback end
  return value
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

local function check_credentials(ctx)
  local config = ctx.config or {}
  local username = lactssl.cfg.string(config, "mythicbeasts_username", "")
  local password = lactssl.cfg.string(config, "mythicbeasts_password", "")
  if username == "" or password == "" then
    return nil, "mythicbeasts incomplete credentials, missing username and/or password"
  end
  return true
end

local function login(ctx)
  local username = lactssl.cfg.string(ctx.config or {}, "mythicbeasts_username", "")
  local password = lactssl.cfg.string(ctx.config or {}, "mythicbeasts_password", "")

  local authURL = endpoint(ctx, "mythicbeasts_auth_api_endpoint", default_auth)
  local response, err = lactssl.http.request({
    method = "POST",
    url = authURL,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = lactssl.util.basic_auth(username, password),
      ["Content-Type"] = "application/x-www-form-urlencoded",
    },
    body = "grant_type=client_credentials",
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "mythicbeasts login failed: " .. describe(response)
  end

  local data, decodeErr = lactssl.json.decode(response.body or "")
  if decodeErr or type(data) ~= "table" then
    return nil, "mythicbeasts login returned invalid JSON"
  end
  if lower(tostring(data.token_type or "")) ~= "bearer" then
    return nil, "mythicbeasts received unexpected token type: " .. tostring(data.token_type or "")
  end
  if not data.access_token or data.access_token == "" then
    return nil, "mythicbeasts login response is missing access_token"
  end
  return data.access_token
end

local function record_path(ctx, zone, leaf)
  local apiURL = endpoint(ctx, "mythicbeasts_api_endpoint", default_api)
  return apiURL .. "/zones/" .. lactssl.encoding.url_path_escape(zone)
    .. "/records/" .. lactssl.encoding.url_path_escape(leaf) .. "/TXT"
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)
  local leaf, subErr = subdomain(fqdn, zone)
  if not leaf then return nil, "mythicbeasts: " .. subErr end

  local token, authErr = login(ctx)
  if not token then return nil, authErr end

  local response, err = lactssl.http.request({
    method = "POST",
    url = record_path(ctx, zone, leaf),
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. token,
      ["Content-Type"] = "application/json",
    },
    json = {
      records = {
        { host = leaf, ttl = ttl, type = "TXT", data = challenge.value },
      },
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local data = lactssl.json.decode(response.body or "")
  if not response.ok then
    return nil, "mythicbeasts create TXT record failed: " .. describe(response)
  end
  if type(data) ~= "table" or tonumber(data.records_added or 0) ~= 1 then
    local message = type(data) == "table" and tostring(data.message or "") or ""
    return nil, "mythicbeasts did not add TXT record for some reason: " .. message
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)
  local leaf, subErr = subdomain(fqdn, zone)
  if not leaf then return nil, "mythicbeasts: " .. subErr end

  local token, authErr = login(ctx)
  if not token then return nil, authErr end

  local response, err = lactssl.http.request({
    method = "DELETE",
    url = record_path(ctx, zone, leaf),
    query = { data = challenge.value },
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. token,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if response.status == 404 then return true end
  local data = lactssl.json.decode(response.body or "")
  if not response.ok then
    return nil, "mythicbeasts remove TXT record failed: " .. describe(response)
  end
  if type(data) == "table" and tonumber(data.records_removed or 0) == 0 then
    return true
  end
  return true
end

return plugin
