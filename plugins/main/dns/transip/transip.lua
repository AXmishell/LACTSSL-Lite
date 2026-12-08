-- lactssl-plugin-files: {"i18n.json":"6dc8c5baa78da93a90323a398981ef019a072eb6b48b21aae5af9972587b022f","plugin.json":"77611b42ff2dc7e8e402490102a4a7a25f937ee6e2c256bac02a1198d1f65cb4"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "transip",
  name = "TransIP",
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
            key = "transip_account_name",
            label = "Account Name",
            required = true,
            type = "text",
          },
          {
            key = "transip_private_key_path",
            label = "Private Key Path",
            required = true,
            type = "text",
          },
        },
        id = "transip",
        name = "TransIP",
      },
    },
  },
}

local BASE_URL = "https://api.transip.nl/v6"
local EXPIRE = 10

local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://dns.google/resolve",
  "https://cloudflare-dns.com/dns-query",
}

local function trim(value) return lactssl.util.trim(tostring(value or "")) end

local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end

local function lower(value) return string.lower(tostring(value or "")) end

local function segment(value) return lactssl.encoding.url_path_escape(tostring(value)) end

local function describe(response)
  return "HTTP " .. tostring((response and response.status) or 0) .. " "
    .. lactssl.util.truncate_utf8(trim((response and response.body) or ""), 300)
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
  return nil, "transip: could not determine DNS zone for " .. name
end

local function relative_name(fqdn, zone)
  local name = strip_dot(fqdn)
  if name == zone then return "@" end
  if lactssl.util.has_suffix(name, "." .. zone) then
    return string.sub(name, 1, #name - #zone - 1)
  end
  return name
end

local function private_key(cfg)
  local pem = lactssl.cfg.string(cfg, "transip_private_key_path", "")
  if trim(pem) == "" then
    return nil, "transip private key content is required"
  end
  if not lactssl.util.contains(pem, "BEGIN") or not lactssl.util.contains(pem, "PRIVATE KEY") then
    return nil, "transip private key content is required: paste the PEM content "
      .. "(file paths are not supported by the Lua plugin host)"
  end
  return pem
end

local function authenticate(account, pem)
  local body = lactssl.json.encode({
    login = account,
    nonce = lactssl.crypto.random_hex(8),
    label = "gotransip-client-" .. tostring(lactssl.time.now_milli()),
    read_only = false,
    expiration_time = "1 day",
    global_key = true,
  })

  local signature, signErr = lactssl.crypto.rsa_sha512_sign(pem, body)
  if not signature then
    return nil, "transip sign auth request failed: " .. tostring(signErr)
  end

  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE_URL .. "/auth",
    headers = {
      ["Content-Type"] = "application/json",
      ["Accept"] = "application/json",
      ["Signature"] = signature,
    },
    body = body,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "transip authentication failed: " .. describe(response)
  end

  local data = lactssl.json.decode(trim(response.body))
  if type(data) ~= "table" then return nil, "transip token response is invalid" end
  local token = data.Token or data.token
  if type(token) ~= "string" or token == "" then
    return nil, "transip token response is missing Token"
  end
  return token
end

local function list_entries(token, domain)
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE_URL .. "/domains/" .. segment(domain) .. "/dns",
    headers = {
      ["Authorization"] = "Bearer " .. token,
      ["Accept"] = "application/json",
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if response.status == 404 then return {} end
  if not response.ok then
    return nil, "transip list dns entries failed: " .. describe(response)
  end
  local data = lactssl.json.decode(trim(response.body))
  if type(data) ~= "table" then return nil, "transip dns entries response is invalid" end
  if type(data.dnsEntries) ~= "table" then return {} end
  return data.dnsEntries
end

local function context_of(ctx)
  local cfg = ctx.config or {}
  local account = trim(lactssl.cfg.string(cfg, "transip_account_name", ""))
  if account == "" then return nil, "transip account name is required" end

  local pem, pemErr = private_key(cfg)
  if not pem then return nil, pemErr end

  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then return nil, zoneErr end

  local token, tokenErr = authenticate(account, pem)
  if not token then return nil, tokenErr end

  return {
    token = token,
    challenge = challenge,
    zone = zone,
    name = relative_name(challenge.fqdn, zone),
  }
end

local function matches(entry, state)
  return type(entry) == "table"
    and trim(entry.name) == state.name
    and lower(trim(entry.type)) == "txt"
    and entry.content == state.challenge.value
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, contextErr = context_of(ctx)
  if not state then return nil, contextErr end

  local entries, listErr = list_entries(state.token, state.zone)
  if not entries then return nil, listErr end
  for _, entry in ipairs(entries) do
    if matches(entry, state) then
      lactssl.log.debug("transip: TXT record already present for " .. state.challenge.fqdn)
      return true
    end
  end

  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE_URL .. "/domains/" .. segment(state.zone) .. "/dns",
    headers = {
      ["Authorization"] = "Bearer " .. state.token,
      ["Accept"] = "application/json",
      ["Content-Type"] = "application/json",
    },
    json = {
      dnsEntry = {
        name = state.name,
        expire = EXPIRE,
        type = "TXT",
        content = state.challenge.value,
      },
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "transip add dns entry failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, contextErr = context_of(ctx)
  if not state then return nil, contextErr end

  local entries, listErr = list_entries(state.token, state.zone)
  if not entries then
    lactssl.log.debug("transip: skip cleanup, cannot list dns entries: " .. tostring(listErr))
    return true
  end

  local deleted = 0
  for _, entry in ipairs(entries) do
    if matches(entry, state) then
      local response, err = lactssl.http.request({
        method = "DELETE",
        url = BASE_URL .. "/domains/" .. segment(state.zone) .. "/dns",
        headers = {
          ["Authorization"] = "Bearer " .. state.token,
          ["Accept"] = "application/json",
          ["Content-Type"] = "application/json",
        },
        json = {
          dnsEntry = {
            name = entry.name,
            expire = entry.expire or EXPIRE,
            type = entry.type or "TXT",
            content = entry.content,
          },
        },
        timeout_ms = 30000,
      })
      if err then return nil, err end
      if not response.ok and response.status ~= 404 then
        return nil, "transip delete dns entry failed: " .. describe(response)
      end
      deleted = deleted + 1
    end
  end
  if deleted == 0 then
    lactssl.log.debug("transip: no matching TXT entry for " .. state.challenge.fqdn)
  end
  return true
end

return plugin
