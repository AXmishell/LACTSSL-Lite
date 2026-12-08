-- lactssl-plugin-files: {"i18n.json":"996b1e7bf21d6daaec4046ae61ff2720bfe8e3c7f82e43acd50259e967cc8c03","plugin.json":"760032769edc3b58b470a4a29373067d4424415bb7c733417f2bb87da920a1a2"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "hurricane",
  name = "Hurricane Electric",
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
            key = "hurricane_tokens",
            label = "Hurricane Tokens",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "hurricane",
        name = "Hurricane Electric",
      },
    },
  },
}

local base_url = "https://dyn.dns.he.net/nic/update"

local function unfqdn(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function effective_domain(domain)
  local name = string.lower(unfqdn(domain))
  name = string.gsub(name, "^%*%.", "")
  return name
end

local function parse_tokens(raw)
  local tokens = {}
  raw = string.gsub(raw or "", "%s+$", "")
  for pair in string.gmatch(raw, "([^,]+)") do
    local zone, token = string.match(pair, "^%s*([^:]+):(.+)$")
    if zone and token then
      tokens[string.lower(unfqdn(zone))] = lactssl.util.trim(token)
    end
  end
  return tokens
end

local function settings(ctx)
  local raw = lactssl.cfg.string(ctx.config or {}, "hurricane_tokens", "")
  if raw == "" then return nil, "hurricane tokens are required" end
  local tokens = parse_tokens(raw)
  if next(tokens) == nil then
    return nil, "hurricane tokens must use the format domain:token,domain:token"
  end
  return { tokens = tokens }
end

local function update(conf, zone, hostname, txt)
  local token = conf.tokens[zone]
  if not token then
    return nil, "hurricane domain " .. zone .. " not found in tokens"
  end
  local response, err = lactssl.http.request({
    method = "POST",
    url = base_url,
    headers = {
      ["Accept"] = "text/plain",
      ["Content-Type"] = "application/x-www-form-urlencoded",
    },
    form = {
      password = token,
      hostname = hostname,
      txt = txt,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "hurricane update failed: HTTP " .. tostring(response.status)
  end
  local body = lactssl.util.trim(response.body or "")
  local code = string.match(body, "^([^%s]+)") or ""
  return code, body
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local conf, conf_err = settings(ctx)
  if not conf then return nil, conf_err end

  local challenge = lactssl.record.get(ctx)
  local zone = effective_domain(ctx.domain)
  local hostname = unfqdn(challenge.fqdn)

  local code, body = update(conf, zone, hostname, challenge.value)
  if not code then return nil, body end
  if code == "good" or code == "nochg" then return true end
  return nil, "hurricane update " .. hostname .. " returned " .. tostring(body)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local conf, conf_err = settings(ctx)
  if not conf then return nil, conf_err end

  local challenge = lactssl.record.get(ctx)
  local zone = effective_domain(ctx.domain)
  local hostname = unfqdn(challenge.fqdn)

  local code, body = update(conf, zone, hostname, ".")
  if not code then return nil, body end
  -- nohost：记录已经不存在，删除视为成功。
  if code == "good" or code == "nochg" or code == "nohost" then return true end
  return nil, "hurricane cleanup " .. hostname .. " returned " .. tostring(body)
end

return plugin
