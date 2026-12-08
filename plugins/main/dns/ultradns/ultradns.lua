-- lactssl-plugin-files: {"i18n.json":"6ae7baa94a44661f582853d45a059fed36fb65c2d12d86ccfdd4a8ff76bea028","plugin.json":"0e24a74d23c3a0e3860452b6cd9624b2966e8c4b306d144b128637e2d02795f1"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "ultradns",
  name = "UltraDNS",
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
            key = "ultradns_endpoint",
            label = "Endpoint",
            type = "text",
          },
          {
            key = "ultradns_username",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "ultradns_password",
            label = "",
            label_key = "meta.field.password.label",
            secret = true,
            type = "password",
          },
        },
        id = "ultradns",
        name = "UltraDNS",
      },
    },
  },
}

local DEFAULT_ENDPOINT = "https://api.ultradns.com/"
local TTL = 120

local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://dns.google/resolve",
  "https://cloudflare-dns.com/dns-query",
}

local function trim(value) return lactssl.util.trim(tostring(value or "")) end

local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end

local function ensure_dot(value)
  local name = strip_dot(value)
  if name == "" then return "" end
  return name .. "."
end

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
  return nil, "ultradns: could not determine DNS zone for " .. name
end

local function base_url(cfg)
  local base = trim(lactssl.cfg.string(cfg, "ultradns_endpoint", ""))
  if base == "" then base = DEFAULT_ENDPOINT end
  return (string.gsub(base, "/+$", ""))
end

local function access_token(base, username, password)
  local response, err = lactssl.http.request({
    method = "POST",
    url = base .. "/authorization/token",
    form = {
      grant_type = "password",
      username = username,
      password = password,
    },
    headers = { ["Accept"] = "application/json" },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local data = lactssl.json.decode(trim((response and response.body) or ""))
  if not response.ok then
    return nil, "ultradns authentication failed: " .. describe(response)
  end
  if type(data) ~= "table" then return nil, "ultradns token response is invalid" end
  local token = data.access_token or data.token
  if type(token) ~= "string" or token == "" then
    return nil, "ultradns token response is missing access_token"
  end
  return token
end

local function rrset_url(base, zone, owner)
  return base .. "/zones/" .. segment(ensure_dot(zone)) .. "/rrsets/TXT/" .. segment(ensure_dot(owner))
end

local function read_rrset(base, token, zone, owner)
  local response, err = lactssl.http.request({
    method = "GET",
    url = rrset_url(base, zone, owner),
    headers = {
      ["Authorization"] = "Bearer " .. token,
      ["Accept"] = "application/json",
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if response.status == 404 then return nil end
  if not response.ok then
    return nil, "ultradns read rrset failed: " .. describe(response)
  end
  local data = lactssl.json.decode(trim(response.body))
  if type(data) ~= "table" then return nil, "ultradns rrset response is invalid" end
  local rrsets = data.rrSets or data.rrsets
  if type(rrsets) ~= "table" then return nil end
  for _, rrset in ipairs(rrsets) do
    if type(rrset) == "table" and (rrset.rrtype == nil or trim(rrset.rrtype) == "TXT") then
      return rrset
    end
  end
  return nil
end

local function write_rrset(base, token, method, zone, owner, values)
  local response, err = lactssl.http.request({
    method = method,
    url = rrset_url(base, zone, owner),
    headers = {
      ["Authorization"] = "Bearer " .. token,
      ["Accept"] = "application/json",
      ["Content-Type"] = "application/json",
    },
    json = {
      ownerName = ensure_dot(owner),
      ttl = TTL,
      rrtype = "TXT",
      rdata = values,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "ultradns write rrset failed: " .. describe(response)
  end
  return true
end

local function context_of(ctx)
  local cfg = ctx.config or {}
  local username = lactssl.cfg.string(cfg, "ultradns_username", "")
  local password = lactssl.cfg.string(cfg, "ultradns_password", "")
  if username == "" or password == "" then
    return nil, "ultradns username and password are required"
  end
  local base = base_url(cfg)
  local token, tokenErr = access_token(base, username, password)
  if not token then return nil, tokenErr end
  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then return nil, zoneErr end
  return { base = base, token = token, challenge = challenge, zone = zone }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, contextErr = context_of(ctx)
  if not state then return nil, contextErr end

  local owner = ensure_dot(state.challenge.fqdn)
  local rrset, readErr = read_rrset(state.base, state.token, state.zone, owner)
  if readErr then
    local message = string.lower(tostring(readErr))
    if not lactssl.util.contains(message, "not found") and not lactssl.util.contains(message, "70005") then
      return nil, readErr
    end
    rrset = nil
  end

  if rrset then
    local values = {}
    local present = false
    if type(rrset.rdata) == "table" then
      for _, value in ipairs(rrset.rdata) do
        values[#values + 1] = value
        if value == state.challenge.value then present = true end
      end
    end
    if present then return true end
    values[#values + 1] = state.challenge.value
    return write_rrset(state.base, state.token, "PUT", state.zone, owner, values)
  end

  return write_rrset(state.base, state.token, "POST", state.zone, owner, { state.challenge.value })
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, contextErr = context_of(ctx)
  if not state then return nil, contextErr end

  local owner = ensure_dot(state.challenge.fqdn)
  local rrset, readErr = read_rrset(state.base, state.token, state.zone, owner)
  if readErr then
    lactssl.log.debug("ultradns: skip cleanup, cannot read rrset: " .. tostring(readErr))
    return true
  end
  if not rrset then return true end

  local remaining = {}
  local found = false
  if type(rrset.rdata) == "table" then
    for _, value in ipairs(rrset.rdata) do
      if value == state.challenge.value then
        found = true
      else
        remaining[#remaining + 1] = value
      end
    end
  end
  if not found then return true end
  if #remaining == 0 then
    local response, err = lactssl.http.request({
      method = "DELETE",
      url = rrset_url(state.base, state.zone, owner),
      headers = {
        ["Authorization"] = "Bearer " .. state.token,
        ["Accept"] = "application/json",
      },
      timeout_ms = 30000,
    })
    if err then return nil, err end
    if not response.ok and response.status ~= 404 then
      return nil, "ultradns delete rrset failed: " .. describe(response)
    end
    return true
  end
  return write_rrset(state.base, state.token, "PUT", state.zone, owner, remaining)
end

return plugin
