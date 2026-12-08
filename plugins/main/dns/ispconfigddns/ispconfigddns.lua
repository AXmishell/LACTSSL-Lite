-- lactssl-plugin-files: {"i18n.json":"0c3aa4ee0e5d9b42795e80b0ab80dcac73a6e6c1fec5dc3cae4f8d93f4ce24b6","plugin.json":"2ff53a2e8571433c293f33ef3036af18e49fdf3037e2705de7d1578a35aaa66a"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "ispconfigddns",
  name = "ISPConfig 3 - Dynamic DNS (DDNS) Module",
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
            key = "ispconfig_ddns_server_url",
            label = "Server URL",
            required = true,
            type = "text",
          },
          {
            key = "ispconfig_ddns_token",
            label = "",
            label_key = "meta.field.token.label",
            required = true,
            type = "password",
          },
        },
        id = "ispconfigddns",
        name = "ISPConfig 3 - Dynamic DNS (DDNS) Module",
      },
    },
  },
}

local function trim_dot(value)
  return (string.gsub(lactssl.util.trim(value or ""), "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function candidates(fqdn)
  local labels = {}
  for label in string.gmatch(trim_dot(fqdn), "[^.]+") do labels[#labels + 1] = label end
  local names = {}
  for i = 1, #labels do
    names[#names + 1] = table.concat(labels, ".", i, #labels)
  end
  return names
end

-- Resolve the authoritative zone through a public DNS-over-HTTPS SOA lookup.
local function lookup_soa(name)
  local response, err = lactssl.http.request({
    method = "GET",
    url = "https://cloudflare-dns.com/dns-query",
    query = { name = name, type = "SOA" },
    headers = { ["Accept"] = "application/dns-json" },
    timeout_ms = 15000,
  })
  if err or not response.ok then return nil end
  local data, decodeErr = lactssl.json.decode(response.body or "")
  if decodeErr or type(data) ~= "table" then return nil end
  local answers = data.Answer
  if type(answers) ~= "table" then answers = data.Authority end
  if type(answers) ~= "table" then return nil end
  for _, answer in ipairs(answers) do
    if tonumber(answer.type) == 6 and answer.name then
      return lower(trim_dot(answer.name))
    end
  end
  return nil
end

local function find_zone(fqdn)
  for _, name in ipairs(candidates(fqdn)) do
    local zone = lookup_soa(name)
    if zone then return zone end
  end
  return nil, "ispconfigddns could not find zone for " .. trim_dot(fqdn)
end

local function config(ctx)
  local cfg = ctx.config or {}
  local serverURL = lactssl.util.trim(lactssl.cfg.string(cfg, "ispconfig_ddns_server_url", ""))
  local token = lactssl.cfg.string(cfg, "ispconfig_ddns_token", "")
  if serverURL == "" then return nil, "ispconfigddns server URL is required" end
  if token == "" then return nil, "ispconfigddns token is required" end
  serverURL = string.gsub(serverURL, "/+$", "")
  return { serverURL = serverURL, token = token }
end

local function change(ctx, clear)
  local cfg, cfgErr = config(ctx)
  if not cfg then return nil, cfgErr end
  local challenge = lactssl.record.get(ctx)
  local zone, zoneErr = find_zone(challenge.fqdn)
  if not zone then return nil, zoneErr end

  local response, err = lactssl.http.request({
    method = clear and "DELETE" or "POST",
    url = cfg.serverURL .. "/ddns/update.php",
    query = {
      action = clear and "delete" or "add",
      zone = zone,
      type = "TXT",
      record = challenge.fqdn,
      data = challenge.value,
    },
    headers = {
      ["Authorization"] = lactssl.util.basic_auth("anonymous", cfg.token),
      ["Accept"] = "application/json",
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if response.ok then return true end
  if clear and response.status == 404 then return true end
  return nil, "ispconfigddns " .. (clear and "delete" or "add") .. " record failed: HTTP "
    .. tostring(response.status) .. " " .. lactssl.util.truncate_utf8(response.body or "", 300)
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, true) end

return plugin
