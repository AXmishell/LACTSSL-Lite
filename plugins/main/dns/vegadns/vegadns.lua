-- lactssl-plugin-files: {"i18n.json":"21515bdba684631a74fcba70932b68bc95c13015d31b3271a266a9a93f883185","plugin.json":"722889629976fb983deb546d2c3d1322e81a158d330694efe96b6587dda44aae"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "vegadns",
  name = "VegaDNS",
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
            key = "vegadns_url",
            label = "Vegadns URL",
            type = "text",
          },
          {
            key = "secret_vegadns_key",
            label = "Secret Vegadns Key",
            secret = true,
            type = "password",
          },
          {
            key = "secret_vegadns_secret",
            label = "Secret Vegadns Secret",
            secret = true,
            type = "password",
          },
        },
        id = "vegadns",
        name = "VegaDNS",
      },
    },
  },
}

local TTL = 10

local function trim(value) return lactssl.util.trim(tostring(value or "")) end

local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end

local function segment(value) return lactssl.encoding.url_path_escape(tostring(value)) end

local function describe(response)
  return "HTTP " .. tostring((response and response.status) or 0) .. " "
    .. lactssl.util.truncate_utf8(trim((response and response.body) or ""), 300)
end

local function base_url(cfg)
  local url = trim(lactssl.cfg.string(cfg, "vegadns_url", ""))
  if url == "" then return nil, "vegadns url is required" end
  url = string.gsub(url, "/+$", "")
  if lactssl.util.has_suffix(url, "/1.0") then return url end
  return url .. "/1.0"
end

local function credentials(cfg)
  local key = lactssl.cfg.string(cfg, "secret_vegadns_key", "")
  local secret = lactssl.cfg.string(cfg, "secret_vegadns_secret", "")
  if key == "" or secret == "" then
    return nil, "vegadns key and secret are required"
  end
  return { key = key, secret = secret }
end

local function get_token(base, creds)
  local response, err = lactssl.http.request({
    method = "POST",
    url = base .. "/token",
    form = { grant_type = "client_credentials" },
    headers = {
      ["Authorization"] = lactssl.util.basic_auth(creds.key, creds.secret),
      ["Accept"] = "application/json",
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "vegadns auth failed: " .. describe(response) end
  local data = lactssl.json.decode(trim(response.body))
  if type(data) ~= "table" then return nil, "vegadns token response is invalid" end
  local token = data.access_token
  if type(token) ~= "string" or token == "" then
    return nil, "vegadns token response is missing access_token"
  end
  local tokenType = trim(data.token_type)
  if tokenType ~= "" and string.lower(tokenType) ~= "bearer" then
    return nil, "vegadns unsupported token type: " .. tokenType
  end
  return token
end

local function headers(token, form)
  local result = {
    ["Authorization"] = "Bearer " .. token,
    ["Accept"] = "application/json",
  }
  if form then result["Content-Type"] = "application/x-www-form-urlencoded" end
  return result
end

local function domains(base, token, name)
  local response, err = lactssl.http.request({
    method = "GET",
    url = base .. "/domains",
    query = { search = name },
    headers = headers(token, false),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "vegadns list domains failed: " .. describe(response) end
  local data = lactssl.json.decode(trim(response.body))
  if type(data) ~= "table" or type(data.domains) ~= "table" then
    return nil, "vegadns domains response is invalid"
  end
  return data.domains
end

local function find_domain(base, token, fqdn)
  local name = strip_dot(fqdn)
  local labels = {}
  for label in string.gmatch(name, "[^.]+") do labels[#labels + 1] = label end
  for index = 1, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    local items, err = domains(base, token, candidate)
    if items then
      for _, item in ipairs(items) do
        if type(item) == "table" and strip_dot(item.domain) == candidate then
          return { id = item.domain_id, name = candidate }
        end
      end
    end
  end
  return nil, "vegadns could not find a domain for " .. name
end

local function list_records(base, token, domainID)
  local response, err = lactssl.http.request({
    method = "GET",
    url = base .. "/records",
    query = { domain_id = tostring(domainID) },
    headers = headers(token, false),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if response.status == 404 then return {} end
  if not response.ok then return nil, "vegadns list records failed: " .. describe(response) end
  local data = lactssl.json.decode(trim(response.body))
  if type(data) ~= "table" then return nil, "vegadns records response is invalid" end
  return data.records or {}
end

local function context_of(ctx)
  local cfg = ctx.config or {}
  local base, baseErr = base_url(cfg)
  if not base then return nil, baseErr end
  local creds, credsErr = credentials(cfg)
  if not creds then return nil, credsErr end
  local token, tokenErr = get_token(base, creds)
  if not token then return nil, tokenErr end
  local challenge = lactssl.record.get(ctx)
  local domain, domainErr = find_domain(base, token, challenge.fqdn)
  if not domain then return nil, domainErr end
  return { base = base, token = token, challenge = challenge, domain = domain }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, contextErr = context_of(ctx)
  if not state then return nil, contextErr end

  local name = strip_dot(state.challenge.fqdn)
  local records, listErr = list_records(state.base, state.token, state.domain.id)
  if not records then return nil, listErr end
  for _, record in ipairs(records) do
    if trim(record.record_type) == "TXT" and strip_dot(record.name) == name
      and record.value == state.challenge.value then
      lactssl.log.debug("vegadns: TXT record already present for " .. name)
      return true
    end
  end

  local response, err = lactssl.http.request({
    method = "POST",
    url = state.base .. "/records",
    form = {
      record_type = "TXT",
      ttl = tostring(TTL),
      domain_id = tostring(state.domain.id),
      name = name,
      value = state.challenge.value,
    },
    headers = headers(state.token, true),
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then return nil, "vegadns create record failed: " .. describe(response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cfg = ctx.config or {}
  local base, baseErr = base_url(cfg)
  if not base then return nil, baseErr end
  local creds, credsErr = credentials(cfg)
  if not creds then return nil, credsErr end

  local state, contextErr = context_of(ctx)
  if not state then
    lactssl.log.debug("vegadns: skip cleanup: " .. tostring(contextErr))
    return true
  end

  local name = strip_dot(state.challenge.fqdn)
  local records, listErr = list_records(state.base, state.token, state.domain.id)
  if not records then
    lactssl.log.debug("vegadns: skip cleanup, cannot list records: " .. tostring(listErr))
    return true
  end

  local deleted = 0
  for _, record in ipairs(records) do
    if trim(record.record_type) == "TXT" and strip_dot(record.name) == name
      and record.value == state.challenge.value and record.record_id then
      local response, err = lactssl.http.request({
        method = "DELETE",
        url = state.base .. "/records/" .. segment(record.record_id),
        headers = headers(state.token, false),
        timeout_ms = 30000,
      })
      if err then return nil, err end
      if not response.ok and response.status ~= 404 then
        return nil, "vegadns delete record failed: " .. describe(response)
      end
      deleted = deleted + 1
    end
  end
  if deleted == 0 then
    lactssl.log.debug("vegadns: no matching TXT record for " .. name)
  end
  return true
end

return plugin
