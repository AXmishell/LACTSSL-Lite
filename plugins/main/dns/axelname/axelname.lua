-- lactssl-plugin-files: {"i18n.json":"c3a684f548cc887e17fec68f721d432ae4b93636abb1e75d161f01ae7d5d84a9","plugin.json":"1dd18f2d6eb4871a0d352f81884da3f43b5f9c17d16b2db2f823d009b57d14a8"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "axelname",
  name = "Axelname",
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
            key = "axelname_nickname",
            label = "Nickname",
            required = true,
            type = "text",
          },
          {
            key = "axelname_token",
            label = "",
            label_key = "meta.field.token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "axelname",
        name = "Axelname",
      },
    },
  },
}

local base_url = "https://my.axelname.ru/rest"

local function credentials(ctx)
  local cfg = ctx.config or {}
  local nickname = lactssl.cfg.string(cfg, "axelname_nickname", "")
  local token = lactssl.cfg.string(cfg, "axelname_token", "")
  if nickname == "" or token == "" then
    return nil, "axelname: axelname_nickname and axelname_token are required"
  end
  return { nickname = nickname, token = token }
end

local function request(ctx, action, query)
  local auth, err = credentials(ctx)
  if not auth then return nil, err end
  local values = {}
  for key, value in pairs(query or {}) do values[key] = value end
  values.token = auth.token
  values.nichdl = auth.nickname
  return lactssl.http.request({
    method = "GET",
    url = base_url .. "/" .. action,
    headers = { ["Accept"] = "application/json" },
    query = values,
    timeout_ms = 30000,
  })
end

local function list_records(ctx, zone)
  local res, err = request(ctx, "dns_list", { domain = zone })
  if err then return nil, err end
  if not res.ok then return nil, "axelname: list records failed: " .. tostring(res.body) end
  local decoded, decodeErr = lactssl.json.decode(res.body)
  if decodeErr then return nil, decodeErr end
  if type(decoded) ~= "table" then return nil, "axelname: invalid response" end
  if decoded.result ~= nil and decoded.result ~= "success" then
    return nil, "axelname: " .. tostring(decoded.error_text or decoded.message or "request failed")
  end
  return decoded.list or {}
end

local function suffix_candidates(host)
  local labels = {}
  for label in string.gmatch(host, "[^.]+") do labels[#labels + 1] = label end
  local out = {}
  for i = 1, #labels do out[#out + 1] = table.concat(labels, ".", i, #labels) end
  return out
end

local function find_zone(ctx, domain)
  for _, candidate in ipairs(suffix_candidates(domain)) do
    local res, err = request(ctx, "dns_list", { domain = candidate })
    if err then return nil, err end
    if res.ok then
      local decoded = lactssl.json.decode(res.body)
      if type(decoded) == "table" and (decoded.result == nil or decoded.result == "success") then
        return candidate
      end
    end
  end
  return nil, "axelname: no zone found for " .. domain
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

  local res, httpErr = request(ctx, "dns_add", {
    domain = zone,
    name = sub,
    type = "TXT",
    value = challenge.value,
  })
  if httpErr then return nil, httpErr end
  if not res.ok then return nil, "axelname: add record failed: " .. tostring(res.body) end
  local decoded, decodeErr = lactssl.json.decode(res.body)
  if decodeErr then return nil, decodeErr end
  if type(decoded) == "table" and decoded.result ~= nil and decoded.result ~= "success" then
    return nil, "axelname: " .. tostring(decoded.error_text or decoded.message or "add record failed")
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local zone, err = find_zone(ctx, ctx.domain)
  if not zone then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local sub = subdomain(challenge.fqdn, zone)

  local records, listErr = list_records(ctx, zone)
  if not records then return nil, listErr end

  for _, record in ipairs(records) do
    if record.type == "TXT" and record.value == challenge.value and
      (record.name == nil or record.name == sub or record.name == "") then
      local res, delErr = request(ctx, "dns_delete", {
        domain = zone,
        id = record.id,
        name = record.name,
        type = record.type,
        value = record.value,
        prio = record.prio,
      })
      if delErr then return nil, delErr end
      if not res.ok then return nil, "axelname: delete record failed: " .. tostring(res.body) end
      local decoded, decodeErr = lactssl.json.decode(res.body)
      if decodeErr then return nil, decodeErr end
      if type(decoded) == "table" and decoded.result ~= nil and decoded.result ~= "success" then
        return nil, "axelname: " .. tostring(decoded.error_text or decoded.message or "delete record failed")
      end
      return true
    end
  end
  return true
end

return plugin
