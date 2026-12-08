-- lactssl-plugin-files: {"i18n.json":"ec2dcf548a59f5123b09dd2cf054bc363e6502837bcf2c34ba642e4c0feaf2da","plugin.json":"5c682b56be44e4f7d2ba99146b86698e999ee2e6c672081d286118faa59bf6a6"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "namesurfer",
  name = "FusionLayer NameSurfer",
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
            key = "namesurfer_base_url",
            label = "",
            label_key = "meta.field.base_url.label",
            type = "text",
          },
          {
            key = "namesurfer_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            secret = true,
            type = "password",
          },
          {
            key = "namesurfer_api_secret",
            label = "",
            label_key = "meta.field.api_secret.label",
            secret = true,
            type = "password",
          },
          {
            key = "namesurfer_view",
            label = "View",
            type = "text",
          },
          {
            key = "namesurfer_insecure_skip_verify",
            label = "Insecure Skip Verify",
            type = "text",
          },
        },
        id = "namesurfer",
        name = "FusionLayer NameSurfer",
      },
    },
  },
}

local ttl = 300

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

local function rpc_url(ctx)
  local base = lactssl.cfg.string(ctx.config or {}, "namesurfer_base_url", "")
  if base == "" then return nil, "namesurfer base URL is required" end
  base = string.gsub(lactssl.util.trim(base), "/+$", "")
  if not lactssl.util.has_suffix(lower(base), "/jsonrpc10") then
    base = base .. "/jsonrpc10"
  end
  return base
end

local function credentials(ctx)
  local config = ctx.config or {}
  local apiKey = lactssl.cfg.string(config, "namesurfer_api_key", "")
  local apiSecret = lactssl.cfg.string(config, "namesurfer_api_secret", "")
  if apiKey == "" or apiSecret == "" then
    return nil, nil, "namesurfer API key and API secret are required"
  end
  return apiKey, apiSecret
end

local function digest(apiKey, apiSecret, parts)
  local values = { apiKey }
  for _, part in ipairs(parts or {}) do values[#values + 1] = tostring(part) end
  values[#values + 1] = apiSecret
  return lactssl.crypto.hmac_sha256(apiSecret, table.concat(values, "&"))
end

local function rpc_error(data)
  if type(data) ~= "table" or data.error == nil then return nil end
  local err = data.error
  if type(err) == "table" then
    local message = tostring(err.string or err.message or "")
    local code = tostring(err.code or "")
    if message ~= "" then return "code: " .. code .. ", message: " .. message end
    return "code: " .. code
  end
  return tostring(err)
end

local function call(ctx, method, parts, rest)
  local url, urlErr = rpc_url(ctx)
  if not url then return nil, urlErr end
  local apiKey, apiSecret, credErr = credentials(ctx)
  if not apiKey then return nil, credErr end

  local params = { apiKey, digest(apiKey, apiSecret, parts) }
  for _, value in ipairs(rest or {}) do params[#params + 1] = value end

  local response, err = lactssl.http.request({
    method = "POST",
    url = url,
    headers = {
      ["Accept"] = "application/json",
      ["Content-Type"] = "application/json",
    },
    json = { id = 1, method = method, params = params },
    skip_verify = lactssl.cfg.bool(ctx.config or {}, "namesurfer_insecure_skip_verify"),
    timeout_ms = 30000,
  })
  if err then return nil, err end

  local data = nil
  if response.body ~= nil and lactssl.util.trim(response.body) ~= "" then
    local decoded, decodeErr = lactssl.json.decode(response.body)
    if decodeErr then return nil, "namesurfer " .. method .. " returned invalid JSON" end
    data = decoded
  end

  if not response.ok then
    return nil, "namesurfer " .. method .. " failed: " .. describe(response)
  end
  if type(data) == "table" then
    local message = rpc_error(data)
    if message then return nil, "namesurfer " .. method .. " failed: " .. message end
    return data.result
  end
  return nil
end

local function view_of(ctx)
  return lactssl.cfg.string(ctx.config or {}, "namesurfer_view", "")
end

local function check_credentials(ctx)
  if lactssl.cfg.string(ctx.config or {}, "namesurfer_base_url", "") == "" then
    return nil, "namesurfer base URL is required"
  end
  local apiKey, apiSecret, credErr = credentials(ctx)
  if not apiKey then return nil, credErr end
  return true
end

local function list_zones(ctx)
  local result, err = call(ctx, "listZones", {}, { "forward" })
  if err then return nil, err end
  if type(result) ~= "table" then return {} end
  return result
end

local function find_zone(ctx, fqdn)
  local zones, err = list_zones(ctx)
  if not zones then return nil, err end

  local domain = lower(unfqdn(fqdn))
  local best = nil
  for _, zone in ipairs(zones) do
    local name = lower(unfqdn(zone.name))
    if name ~= "" and (domain == name or lactssl.util.has_suffix(domain, "." .. name)) then
      if not best or #name > #best then best = name end
    end
  end

  if not best then return nil, "namesurfer no zone found for " .. fqdn end
  return best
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

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone, zoneErr = find_zone(ctx, fqdn)
  if not zone then return nil, zoneErr end

  local sub, subErr = subdomain(fqdn, zone)
  if not sub then return nil, "namesurfer: " .. subErr end

  local view = view_of(ctx)
  local record = { name = sub, type = "TXT", ttl = ttl, data = challenge.value }

  local result, err = call(ctx, "addDNSRecord", {
    zone, view, sub, "TXT", tostring(ttl), challenge.value,
  }, {
    zone, view, record,
  })
  if err then return nil, err end
  if result == false then return nil, "namesurfer addDNSRecord failed" end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone, zoneErr = find_zone(ctx, fqdn)
  if not zone then return nil, zoneErr end

  local view = view_of(ctx)
  local pattern = lower(unfqdn(challenge.fqdn))

  local nodes, err = call(ctx, "searchDNSHosts", { pattern }, { pattern })
  if err then return nil, err end
  if type(nodes) ~= "table" then return true end

  local empty = { name = "", type = "", data = "", ttl = 0 }
  for _, node in ipairs(nodes) do
    if type(node) == "table"
      and string.upper(tostring(node.type or "")) == "TXT"
      and tostring(node.data or "") == challenge.value then
      local result, updateErr = call(ctx, "updateDNSHost", { zone, view }, {
        zone, view, node, empty,
      })
      if updateErr then return nil, updateErr end
      if result == false then return nil, "namesurfer updateDNSHost failed" end
    end
  end

  return true
end

return plugin
