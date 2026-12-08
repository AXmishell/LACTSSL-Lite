-- lactssl-plugin-files: {"i18n.json":"3743aa58d8324721314048fddd3456378d372bc02ca2f45d793925993474cce8","plugin.json":"1a735549b109543773c1a859a4590d1c8ded3c47cd8c8e62648705a737b7a30c"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "onecloudru",
  name = "1cloud.ru",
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
            key = "onecloudru_token",
            label = "",
            label_key = "meta.field.token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "onecloudru",
        name = "1cloud.ru",
      },
    },
  },
}

local base_url = "https://api.1cloud.ru"
local ttl = 300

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

local function token_of(ctx)
  local token = lactssl.cfg.string(ctx.config or {}, "onecloudru_token", "")
  if token == "" then return nil, "1cloud.ru token is required" end
  return token
end

local function call(ctx, method, path, payload)
  local token, tokenErr = token_of(ctx)
  if not token then return nil, tokenErr end
  local options = {
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. token,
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
    return nil, "1cloud.ru " .. action .. " returned invalid JSON"
  end
  return data
end

local function list_domains(ctx)
  local response, err = call(ctx, "GET", "/dns")
  if err then return nil, err end
  local data, decodeErr = decode(response, "list domains")
  if not data then return nil, decodeErr end
  if not response.ok then
    return nil, "1cloud.ru list domains failed: " .. describe(response)
  end
  return data
end

local function domain_matches(domain, zone)
  return type(domain) == "table"
    and lower(unfqdn(tostring(domain.Name or ""))) == lower(unfqdn(zone))
end

local function find_zone(domains, fqdn)
  local labels = labels_of(lower(unfqdn(fqdn)))
  for index = 1, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    for _, domain in ipairs(domains) do
      if domain_matches(domain, candidate) then return domain, candidate end
    end
  end
  return nil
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

local function resolve(ctx)
  local _, tokenErr = token_of(ctx)
  if tokenErr then return nil, tokenErr end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local domains, err = list_domains(ctx)
  if not domains then return nil, err end
  local zone, zoneName = find_zone(domains, fqdn)
  if not zone then return nil, "1cloud.ru zone not found for " .. fqdn end
  local sub, subErr = subdomain(fqdn, zoneName)
  if not sub then return nil, subErr end
  return { challenge = challenge, fqdn = fqdn, zone = zone, zone_name = zoneName, sub = sub }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local response, err = call(ctx, "POST", "/dns/recordtxt", {
    DomainId = tostring(state.zone.ID),
    Name = state.sub,
    TTL = tostring(ttl),
    Text = state.challenge.value,
  })
  if err then return nil, err end
  local data, decodeErr = decode(response, "create record")
  if not data then return nil, decodeErr end
  if not response.ok then
    return nil, "1cloud.ru create record failed: " .. describe(response)
  end
  if data.ID == nil then
    return nil, "1cloud.ru create record returned no record ID"
  end
  return true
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

  local records = state.zone.LinkedRecords
  if type(records) ~= "table" then return true end
  for _, record in ipairs(records) do
    if type(record) == "table" and record.ID ~= nil
      and string.upper(tostring(record.TypeRecord or "")) == "TXT"
      and tostring(record.Text or "") == state.challenge.value then
      local host = lower(unfqdn(tostring(record.HostName or "")))
      if host == state.sub or host == state.fqdn then
        local response, err = call(ctx, "DELETE", "/dns/"
          .. lactssl.encoding.url_path_escape(tostring(state.zone.ID)) .. "/"
          .. lactssl.encoding.url_path_escape(tostring(record.ID)))
        if err then return nil, err end
        if not response.ok and response.status ~= 404 then
          return nil, "1cloud.ru delete record failed: " .. describe(response)
        end
      end
    end
  end
  return true
end

return plugin
