-- lactssl-plugin-files: {"i18n.json":"294f550c99f2381173bbc2e60048fd3cc8913c3244cc6e270a33ce29a1d6cf59","plugin.json":"891587713b724218a7e986480f6fed5e5d354904736357e0688cfbd3794315bf"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "dnshomede",
  name = "dnsHome.de",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "dns.provider", version = "1", methods = { "present", "cleanup" } },
  },
  permissions = { "dns:write", "network:http", "network:https", "network:private" },
  metadata = {
    providers = {
      {
        fields = {
          {
            key = "dnshomede_credentials",
            label = "Dnshomede Credentials",
            required = true,
            secret = true,
            type = "textarea",
          },
        },
        id = "dnshomede",
        name = "dnsHome.de",
      },
    },
  },
}

local endpoint = "https://www.dnshome.de/dyndns.php"

local function trim_dot(value)
  return (string.gsub(lactssl.util.trim(value or ""), "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function parse_credentials(raw)
  local credentials = {}
  for part in string.gmatch(raw or "", "[^,;\n\r]+") do
    local colon = string.find(part, ":", 1, true)
    if colon then
      local domain = lower(trim_dot(string.sub(part, 1, colon - 1)))
      local password = lactssl.util.trim(string.sub(part, colon + 1))
      if domain ~= "" and password ~= "" then
        credentials[#credentials + 1] = { domain = domain, password = password }
      end
    end
  end
  return credentials
end

local function select_credential(credentials, domain)
  for _, item in ipairs(credentials) do
    if item.domain == domain then return item end
  end
  return nil
end

local function change(ctx, clear)
  local raw = lactssl.cfg.string(ctx.config or {}, "dnshomede_credentials", "")
  if raw == "" then return nil, "dnshomede credentials are required" end
  local credentials = parse_credentials(raw)
  if #credentials == 0 then return nil, "dnshomede credentials are invalid" end
  local domain = lower(trim_dot(ctx.domain or ""))
  domain = string.gsub(domain, "^%*%.", "")
  local credential = select_credential(credentials, domain)
  if not credential then
    return nil, "dnshomede: domain " .. domain .. " not found in credentials"
  end
  local challenge = lactssl.record.get(ctx)
  local response, err = lactssl.http.request({
    method = "POST",
    url = endpoint,
    query = {
      acme = clear and "rm" or "add",
      txt = clear and "" or challenge.value,
    },
    headers = {
      ["Authorization"] = lactssl.util.basic_auth(credential.domain, credential.password),
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local body = lactssl.util.trim(response.body or "")
  if clear and response.status == 404 then return true end
  if response.status ~= 200 then
    return nil, "dnshomede update failed: " .. string.sub(body, 1, 300)
  end
  if string.sub(body, 1, #"successfully") ~= "successfully" then
    return nil, "dnshomede update failed: " .. string.sub(body, 1, 300)
  end
  return true
end

function plugin.present(ctx) return change(ctx, false) end
function plugin.cleanup(ctx) return change(ctx, true) end

return plugin
