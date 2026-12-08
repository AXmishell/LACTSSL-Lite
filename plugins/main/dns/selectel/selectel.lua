-- lactssl-plugin-files: {"i18n.json":"3034e9a884f7156ebb3ed47a20421e563871d44fd796b050571e781f9e0262cd","plugin.json":"5ce36ce58a9372ad963b5857d53b2918c562c20a8583b5f1af300096398c63b1"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "selectel",
  name = "Selectel Domains API",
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
            key = "selectel_base_url",
            label = "",
            label_key = "meta.field.base_url.label",
            type = "text",
          },
          {
            key = "selectel_api_token",
            label = "",
            label_key = "meta.field.api_token.label",
            secret = true,
            type = "password",
          },
        },
        id = "selectel",
        name = "Selectel Domains API",
      },
    },
  },
}

local default_base_url = "https://api.selectel.ru/domains/v1"
local ttl = 60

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

local function credentials(ctx)
  local cfg = ctx.config or {}
  local token = lactssl.cfg.string(cfg, "selectel_api_token", "")
  if token == "" then return nil, "selectel api token is required" end

  local base = lactssl.cfg.string(cfg, "selectel_base_url", "")
  if base == "" then base = default_base_url end
  base = string.gsub(base, "/+$", "")
  return token, base
end

local function call(ctx, method, path, payload)
  local token, base = credentials(ctx)
  if not token then return nil, base end

  local request = {
    method = method,
    url = base .. path,
    headers = {
      ["Accept"] = "application/json",
      ["X-Token"] = token,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then
    request.headers["Content-Type"] = "application/json"
    request.json = payload
  end
  return lactssl.http.request(request)
end

-- find_domain_id 与 lego 一致：域名不存在时逐级去掉最左标签重试。
local function find_domain_id(ctx, domainName)
  local candidate = lower(unfqdn(domainName))
  while candidate ~= "" do
    local response, err = call(ctx, "GET", "/" .. lactssl.encoding.url_path_escape(candidate), nil)
    if err then return nil, err end
    if response.ok then
      local data = lactssl.json.decode(response.body or "")
      if type(data) == "table" and data.id ~= nil then
        return tostring(data.id)
      end
      return nil, "selectel domain id missing in response: " .. candidate
    end

    local labelCount = 0
    for _ in string.gmatch(candidate, "[^.]+") do labelCount = labelCount + 1 end
    if response.status ~= 404 or labelCount <= 2 then
      return nil, "selectel domain not found: " .. candidate .. " (" .. describe(response) .. ")"
    end

    local _, after = string.find(candidate, "%.")
    candidate = string.sub(candidate, (after or #candidate) + 1)
    candidate = unfqdn(candidate)
  end
  return nil, "selectel domain not found: " .. tostring(domainName)
end

local function records_url(domainID)
  return "/" .. lactssl.encoding.url_path_escape(domainID) .. "/records/"
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if lactssl.cfg.string(ctx.config or {}, "selectel_api_token", "") == "" then
    return nil, "selectel api token is required"
  end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)

  local domainID, idErr = find_domain_id(ctx, ctx.domain or "")
  if not domainID then return nil, idErr end

  local response, err = call(ctx, "POST", records_url(domainID), {
    type = "TXT",
    ttl = ttl,
    name = fqdn,
    content = challenge.value,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "selectel add record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if lactssl.cfg.string(ctx.config or {}, "selectel_api_token", "") == "" then
    return nil, "selectel api token is required"
  end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)

  local domainID, idErr = find_domain_id(ctx, ctx.domain or "")
  if not domainID then
    if lactssl.util.contains(lower(tostring(idErr)), "domain not found") then return true end
    return nil, idErr
  end

  local listResponse, err = call(ctx, "GET", records_url(domainID), nil)
  if err then return nil, err end
  if listResponse.status == 404 then return true end
  if not listResponse.ok then
    return nil, "selectel list records failed: " .. describe(listResponse)
  end

  local records = lactssl.json.decode(listResponse.body or "")
  if type(records) ~= "table" then return true end
  if type(records.records) == "table" then records = records.records end

  for _, record in ipairs(records) do
    if type(record) == "table"
      and string.upper(tostring(record.type or "")) == "TXT"
      and lower(unfqdn(tostring(record.name or ""))) == fqdn
      and tostring(record.content or "") == challenge.value
      and record.id ~= nil then
      local deleteResponse, deleteErr = call(ctx, "DELETE",
        records_url(domainID) .. lactssl.encoding.url_path_escape(tostring(record.id)), nil)
      if deleteErr then return nil, deleteErr end
      if deleteResponse.status ~= 404 and not deleteResponse.ok then
        return nil, "selectel delete record failed: " .. describe(deleteResponse)
      end
    end
  end
  return true
end

return plugin
