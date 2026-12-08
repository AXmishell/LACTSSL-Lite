-- lactssl-plugin-files: {"i18n.json":"8a3b674a21989c16f4de444aaa948e85d19511681a384dc150b132aabc443820","plugin.json":"8fb4e36ee51abd665da8ef7d2c8bfdc77843a91a60cd41b9236c9cc5b7258f58"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "vscale",
  name = "Vscale Domains API",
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
            key = "vscale_base_url",
            label = "",
            label_key = "meta.field.base_url.label",
            type = "text",
          },
          {
            key = "vscale_api_token",
            label = "",
            label_key = "meta.field.api_token.label",
            secret = true,
            type = "password",
          },
        },
        id = "vscale",
        name = "Vscale Domains API",
      },
    },
  },
}

local DEFAULT_BASE = "https://api.vscale.io/v1/domains"
local TTL = 60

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
    return nil, "vscale " .. action .. " returned invalid JSON"
  end
  return data
end

local function config_of(ctx)
  local cfg = (ctx and ctx.config) or {}
  local base = trim(lactssl.cfg.string(cfg, "vscale_base_url", ""))
  if base == "" then base = DEFAULT_BASE end
  base = (string.gsub(base, "/+$", ""))
  return {
    base = base,
    token = trim(lactssl.cfg.string(cfg, "vscale_api_token", "")),
  }
end

local function validate(config)
  if config.token == "" then return nil, "vscale missing credentials: API token" end
  return true
end

local function call(config, method, path, payload)
  local options = {
    method = method,
    url = config.base .. path,
    headers = {
      ["Accept"] = "application/json",
      ["X-Token"] = config.token,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function get_domain(config, name)
  local current = lower(name)
  while true do
    local response, err = call(config, "GET", "/" .. lactssl.encoding.url_path_escape(current), nil)
    if err then return nil, err end
    if response.ok then
      local data, decodeErr = decode(response, "get domain")
      if not data then return nil, decodeErr end
      if data.id ~= nil then return data end
      return nil, "vscale get domain returned no id"
    end
    if response.status == 404 and select(2, string.gsub(current, "%.", "")) > 1 then
      local _, dot = string.find(current, ".", 1, true)
      if not dot then break end
      current = string.sub(current, dot + 1)
    else
      return nil, "vscale get domain failed: " .. describe(response)
    end
  end
  return nil, "vscale domain not found: " .. lower(name)
end

local function records_path(domain_id)
  return "/" .. lactssl.encoding.url_path_escape(tostring(domain_id)) .. "/records/"
end

local function list_records(config, domain_id)
  local response, err = call(config, "GET", records_path(domain_id), nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "vscale list records failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list records")
  if not data then return nil, decodeErr end
  local list = data
  if type(data.data) == "table" then list = data.data end
  if type(list) ~= "table" then return {} end
  return list
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local domain_name = lower(ctx.domain or "")
  if domain_name == "" then return nil, "vscale missing domain" end

  local domain, domainErr = get_domain(config, domain_name)
  if not domain then return nil, domainErr end
  local domain_id = domain.id

  -- 避免重复 present 写入相同 TXT。
  local records, listErr = list_records(config, domain_id)
  if records then
    for _, record in ipairs(records) do
      if type(record) == "table"
        and string.upper(tostring(record.type or "")) == "TXT"
        and lower(record.name or "") == fqdn
        and tostring(record.content or "") == challenge.value then
        return true
      end
    end
  end

  local response, err = call(config, "POST", records_path(domain_id), {
    name = fqdn .. ".",
    type = "TXT",
    ttl = TTL,
    content = challenge.value,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "vscale add record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = config_of(ctx)
  local ok, configErr = validate(config)
  if not ok then return nil, configErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local domain_name = lower(ctx.domain or "")
  if domain_name == "" then return nil, "vscale missing domain" end

  local domain, domainErr = get_domain(config, domain_name)
  if not domain then
    if string.find(domainErr or "", "not found", 1, true) then return true end
    return nil, domainErr
  end
  local domain_id = domain.id

  local records, listErr = list_records(config, domain_id)
  if not records then return nil, listErr end

  for _, record in ipairs(records) do
    if type(record) == "table"
      and string.upper(tostring(record.type or "")) == "TXT"
      and lower(record.name or "") == fqdn
      and tostring(record.content or "") == challenge.value
      and record.id ~= nil then
      local response, err = call(config, "DELETE",
        records_path(domain_id) .. lactssl.encoding.url_path_escape(tostring(record.id)), nil)
      if err then return nil, err end
      if response.status ~= 404 and not response.ok then
        return nil, "vscale delete record failed: " .. describe(response)
      end
    end
  end
  return true
end

return plugin
