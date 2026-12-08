-- lactssl-plugin-files: {"i18n.json":"a6b74e712addfaeeeba94a0bf93718dd9344c4442553cbf99a3d5847ecea8eb0","plugin.json":"7454e19fc806bb2da9caef914816696fc80d179daacbf2a37f552ce258cb3b1e"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "artfiles",
  name = "ArtFiles",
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
            key = "artfiles_username",
            label = "",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "artfiles_password",
            label = "",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "artfiles",
        name = "ArtFiles",
      },
    },
  },
}

local base_url = "https://dcp.c.artfiles.de/api"

local function credentials(ctx)
  local cfg = ctx.config or {}
  local username = lactssl.cfg.string(cfg, "artfiles_username", "")
  local password = lactssl.cfg.string(cfg, "artfiles_password", "")
  if username == "" or password == "" then
    return nil, "artfiles: artfiles_username and artfiles_password are required"
  end
  return {
    username = username,
    authorization = lactssl.util.basic_auth(username, password),
  }
end

local function request(ctx, method, path, query)
  local auth, err = credentials(ctx)
  if not auth then return nil, err end
  return lactssl.http.request({
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = auth.authorization,
    },
    query = query,
    timeout_ms = 30000,
  })
end

local function suffix_candidates(host)
  local labels = {}
  for label in string.gmatch(host, "[^.]+") do labels[#labels + 1] = label end
  local out = {}
  for i = 1, #labels do out[#out + 1] = table.concat(labels, ".", i, #labels) end
  return out
end

local function find_zone(ctx, domain)
  local res, err = request(ctx, "GET", "/domain/get_domains.html")
  if err then return nil, err end
  if not res.ok then return nil, "artfiles: list domains failed: " .. tostring(res.body) end

  local known = {}
  for line in string.gmatch(res.body, "[^\r\n]+") do
    local name = string.match(line, '^%s*"([^"]+)"') or string.match(line, "^%s*([^%s]+)")
    if name then known[string.lower(lactssl.util.trim(name))] = true end
  end

  for _, candidate in ipairs(suffix_candidates(domain)) do
    if known[string.lower(candidate)] then return candidate end
  end
  return nil, "artfiles: no domain found for " .. domain
end

local function parse_txt(raw)
  local entries = {}
  for line in string.gmatch(raw or "", "[^\r\n]+") do
    local name, value = string.match(lactssl.util.trim(line), "^(%S+)%s+(.+)$")
    if name then entries[#entries + 1] = { name = name, value = value } end
  end
  return entries
end

local function format_txt(entries)
  table.sort(entries, function(left, right)
    if left.name == right.name then return left.value < right.value end
    return left.name < right.name
  end)
  local lines = {}
  for _, entry in ipairs(entries) do
    lines[#lines + 1] = entry.name .. " " .. entry.value
  end
  return table.concat(lines, "\n")
end

local function load_txt(ctx, zone)
  local res, err = request(ctx, "GET", "/dns/get_dns.html", { domain = zone })
  if err then return nil, err end
  if not res.ok then return nil, "artfiles: get DNS records failed: " .. tostring(res.body) end
  local decoded, decodeErr = lactssl.json.decode(res.body)
  if decodeErr then return nil, decodeErr end
  local data = decoded and decoded.data or {}
  return parse_txt(data["TXT"])
end

local function save_txt(ctx, zone, entries)
  local res, err = request(ctx, "POST", "/dns/set_dns.html", {
    domain = zone,
    TXT = format_txt(entries),
  })
  if err then return nil, err end
  if not res.ok then return nil, "artfiles: set DNS records failed: " .. tostring(res.body) end
  return true
end

local function subdomain(fqdn, zone)
  local f = string.gsub(fqdn, "%.$", "")
  if f == zone then return "@" end
  local suffix = "." .. zone
  if string.sub(f, -#suffix) == suffix then
    return string.sub(f, 1, #f - #suffix)
  end
  return f
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local zone, err = find_zone(ctx, ctx.domain)
  if not zone then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local sub = subdomain(challenge.fqdn, zone)
  local quoted = '"' .. challenge.value .. '"'

  local entries, loadErr = load_txt(ctx, zone)
  if not entries then return nil, loadErr end

  local exists = false
  for _, entry in ipairs(entries) do
    if entry.name == sub and entry.value == quoted then exists = true end
  end
  if not exists then entries[#entries + 1] = { name = sub, value = quoted } end

  return save_txt(ctx, zone, entries)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local zone, err = find_zone(ctx, ctx.domain)
  if not zone then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local sub = subdomain(challenge.fqdn, zone)
  local quoted = '"' .. challenge.value .. '"'

  local entries, loadErr = load_txt(ctx, zone)
  if not entries then return nil, loadErr end

  local kept = {}
  for _, entry in ipairs(entries) do
    if entry.name ~= sub or entry.value ~= quoted then kept[#kept + 1] = entry end
  end

  if #kept == #entries then return true end
  return save_txt(ctx, zone, kept)
end

return plugin
