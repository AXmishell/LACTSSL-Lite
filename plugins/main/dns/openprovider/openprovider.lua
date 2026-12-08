-- lactssl-plugin-files: {"i18n.json":"8b0a8a3bc123a1210573ed164ae95ca549a6d26bab4d4e0158736897e7545842","plugin.json":"2ec4dbb07d92c4ac332f0e02e0515f1f10d2796aa2d86aa0ab82ad1aecad1068"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "openprovider",
  name = "Openprovider",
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
            key = "openprovider_username",
            label = "The user's name",
            required = true,
            type = "text",
          },
          {
            key = "openprovider_password",
            label = "The user's password",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "openprovider",
        name = "Openprovider",
      },
    },
  },
}

local base_url = "https://api.openprovider.eu/v1beta"
local ttl = 600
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
  return (string.gsub(lactssl.util.trim(name or ""), "%.$", ""))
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
  if text == "" then return "HTTP " .. tostring((response and response.status) or 0) end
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

local function find_zone_name(fqdn)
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
  if name == target then return "" end
  local suffix = "." .. target
  if string.sub(name, -#suffix) ~= suffix then
    return nil, name .. " is not a subdomain of " .. target
  end
  return string.sub(name, 1, #name - #suffix)
end

local function credentials_of(ctx)
  local config = ctx.config or {}
  local username = lactssl.cfg.string(config, "openprovider_username", "")
  local password = lactssl.cfg.string(config, "openprovider_password", "")
  if username == "" or password == "" then
    return nil, "openprovider username and password are required"
  end
  return { username = username, password = password }
end

local function request(ctx, method, path, options)
  options = options or {}
  options.method = method
  options.url = base_url .. path
  options.timeout_ms = 30000
  options.headers = options.headers or {}
  options.headers["Accept"] = "application/json"
  return lactssl.http.request(options)
end

local function login(ctx)
  local creds, credErr = credentials_of(ctx)
  if not creds then return nil, credErr end
  local response, err = request(ctx, "POST", "/auth/login", {
    json = {
      username = creds.username,
      password = creds.password,
      ip = "0.0.0.0",
    },
  })
  if err then return nil, err end
  local data = nil
  if response.body ~= nil and lactssl.util.trim(response.body) ~= "" then
    data = lactssl.json.decode(response.body)
  end
  if not response.ok or type(data) ~= "table" then
    return nil, "openprovider login failed: " .. describe(response)
  end
  if type(data.data) ~= "table" or tostring(data.data.token or "") == "" then
    return nil, "openprovider login returned no token: " .. tostring(data.desc or "")
  end
  return tostring(data.data.token)
end

local function auth_headers(token)
  return {
    ["Accept"] = "application/json",
    ["Authorization"] = "Bearer " .. token,
  }
end

local function list_zones(ctx, token, zone_name)
  local offset = 0
  local limit = 500
  for _ = 1, 40 do
    local response, err = request(ctx, "GET", "/dns/zones", {
      query = {
        limit = tostring(limit),
        offset = tostring(offset),
        name_pattern = zone_name,
      },
      headers = auth_headers(token),
    })
    if err then return nil, err end
    local data = nil
    if response.body ~= nil and lactssl.util.trim(response.body) ~= "" then
      data = lactssl.json.decode(response.body)
    end
    if not response.ok or type(data) ~= "table" or type(data.data) ~= "table" then
      return nil, "openprovider list zones failed: " .. describe(response)
    end
    local results = data.data.results
    if type(results) ~= "table" then return nil, "openprovider list zones response has no results" end
    for _, zone in ipairs(results) do
      if type(zone) == "table"
        and lower(unfqdn(tostring(zone.name or ""))) == lower(unfqdn(zone_name)) then
        return zone
      end
    end
    if #results < limit then break end
    offset = offset + limit
  end
  return nil, "openprovider zone not found: " .. zone_name
end

local function resolve(ctx)
  local token, loginErr = login(ctx)
  if not token then return nil, loginErr end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local zone_name = find_zone_name(fqdn)
  local zone, zoneErr = list_zones(ctx, token, zone_name)
  if not zone then return nil, zoneErr end
  local sub, subErr = subdomain(fqdn, zone_name)
  if not sub then return nil, subErr end
  return {
    token = token,
    challenge = challenge,
    fqdn = fqdn,
    zone_name = zone_name,
    zone = zone,
    sub = sub,
  }
end

local function update_zone(ctx, state, records)
  local response, err = request(ctx, "PUT",
    "/dns/zones/" .. lactssl.encoding.url_path_escape(state.zone_name), {
      headers = auth_headers(state.token),
      json = {
        id = state.zone.id,
        name = state.zone.name or state.zone_name,
        records = records,
      },
    })
  if err then return nil, err end
  local data = nil
  if response.body ~= nil and lactssl.util.trim(response.body) ~= "" then
    data = lactssl.json.decode(response.body)
  end
  return response, data
end

local function api_error(data, response)
  if type(data) == "table" then
    local message = tostring(data.desc or "")
    if message ~= "" then return message end
  end
  return describe(response)
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local response, data = update_zone(ctx, state, {
    add = {
      {
        name = state.sub,
        ttl = ttl,
        type = "TXT",
        value = state.challenge.value,
      },
    },
  })
  if not response then return nil, data end
  if not response.ok then
    return nil, "openprovider add record failed: " .. api_error(data, response)
  end
  if type(data) == "table" and type(data.data) == "table" and data.data.success == false then
    return nil, "openprovider add record failed: " .. api_error(data, response)
  end
  return true
end

local function record_matches(record, state)
  if type(record) ~= "table" then return false end
  if string.upper(tostring(record.type or "")) ~= "TXT" then return false end
  if tostring(record.value or "") ~= state.challenge.value then return false end
  local name = lower(unfqdn(tostring(record.name or "")))
  return name == state.sub or name == state.fqdn or name == ""
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then
    if type(resolveErr) == "string" and string.find(resolveErr, "zone not found", 1, true) then
      return true
    end
    return nil, resolveErr
  end

  local records = state.zone.records
  if type(records) == "table" and #records > 0 then
    local found = false
    for _, record in ipairs(records) do
      if record_matches(record, state) then found = true end
    end
    if not found then return true end
  end

  local response, data = update_zone(ctx, state, {
    remove = {
      {
        name = state.sub,
        ttl = ttl,
        type = "TXT",
        value = state.challenge.value,
      },
    },
  })
  if not response then return nil, data end
  if response.status == 404 then return true end
  if not response.ok then
    local message = api_error(data, response)
    if string.find(lower(message), "not found", 1, true) then return true end
    return nil, "openprovider delete record failed: " .. message
  end
  return true
end

return plugin
