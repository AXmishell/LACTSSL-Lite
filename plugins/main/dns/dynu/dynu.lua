-- lactssl-plugin-files: {"i18n.json":"a0e5fb64bd7acdf76f4c4e6c28a900f228f9d03a976d3ae0f8438a38d78bcec1","plugin.json":"8509117c1d0e66721c6316df02498f55d7a40a2cb51ad7ffc05b8c78d1172876"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "dynu",
  name = "Dynu DNS",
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
            key = "dynu_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "dynu",
        name = "Dynu DNS",
      },
    },
  },
}

local base_url = "https://api.dynu.com/v2"
local ttl = 300

local function unfqdn(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function id_text(value)
  local number = tonumber(value)
  if number then return string.format("%.0f", number) end
  return tostring(value or "")
end

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(text, 300)
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "dynu " .. action .. " returned invalid JSON"
  end
  return data
end

local function failed(data, response)
  if not response.ok then return true end
  local code = tonumber(data and data.statusCode or response.status) or 0
  return code < 200 or code >= 300
end

local function error_text(data, response)
  if data and type(data.exception) == "table" and data.exception.message then
    return tostring(data.exception.message)
  end
  return describe(response)
end

local function request(ctx, method, path, payload, query)
  local key = lactssl.cfg.string(ctx.config or {}, "dynu_api_key", "")
  if key == "" then return nil, "dynu api key is required" end
  local options = {
    method = method,
    url = base_url .. path,
    headers = { ["Api-Key"] = key, ["Accept"] = "application/json" },
    timeout_ms = 30000,
  }
  if query then options.query = query end
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function root_domain(ctx, name)
  local response, err = request(ctx, "GET", "/dns/getroot/" .. name, nil, nil)
  if err then return nil, err end
  local data, decodeErr = decode(response, "get root domain")
  if decodeErr then return nil, decodeErr end
  if failed(data, response) then
    return nil, "dynu get root domain failed: " .. error_text(data, response)
  end
  if not data.domainName or tostring(data.domainName) == "" then
    return nil, "dynu did not return a root domain for " .. name
  end
  return data
end

local function records(ctx, name)
  local response, err = request(ctx, "GET", "/dns/record/" .. name, nil, { recordType = "TXT" })
  if err then return nil, err end
  local data, decodeErr = decode(response, "list records")
  if decodeErr then return nil, decodeErr end
  if failed(data, response) then
    return nil, "dynu list records failed: " .. error_text(data, response)
  end
  local list = data.dnsRecords
  if type(list) ~= "table" then return {} end
  return list
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local name = unfqdn(challenge.fqdn)

  local root, rootErr = root_domain(ctx, name)
  if not root then return nil, rootErr end

  local existing, listErr = records(ctx, name)
  if not existing then return nil, listErr end
  for _, record in ipairs(existing) do
    if tostring(record.hostname or "") == name and tostring(record.textData or "") == challenge.value then
      return true
    end
  end

  local domain_name = tostring(root.domainName or "")
  local sub = "@"
  if string.lower(name) ~= string.lower(domain_name) then
    local suffix = "." .. string.lower(domain_name)
    if string.sub(string.lower(name), -#suffix) ~= suffix then
      return nil, "dynu record " .. name .. " is not inside root domain " .. domain_name
    end
    sub = string.sub(name, 1, #name - #suffix)
  end

  local response, err = request(ctx, "POST", "/dns/" .. id_text(root.id) .. "/record", {
    recordType = "TXT",
    domainName = domain_name,
    hostname = name,
    nodeName = sub,
    textData = challenge.value,
    state = true,
    ttl = ttl,
  }, nil)
  if err then return nil, err end
  local data, decodeErr = decode(response, "add record")
  if decodeErr then return nil, decodeErr end
  if failed(data, response) then
    return nil, "dynu add record failed: " .. error_text(data, response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local name = unfqdn(challenge.fqdn)

  local root, rootErr = root_domain(ctx, name)
  if not root then return nil, rootErr end

  local existing, listErr = records(ctx, name)
  if not existing then return nil, listErr end

  local domain_id = id_text(root.id)
  for _, record in ipairs(existing) do
    if tostring(record.hostname or "") == name and tostring(record.textData or "") == challenge.value then
      local response, err = request(ctx, "DELETE", "/dns/" .. domain_id .. "/record/" .. id_text(record.id), nil, nil)
      if err then return nil, err end
      if response.status ~= 404 then
        local data, decodeErr = decode(response, "delete record")
        if decodeErr then return nil, decodeErr end
        if failed(data, response) then
          return nil, "dynu delete record failed: " .. error_text(data, response)
        end
      end
    end
  end
  return true
end

return plugin
