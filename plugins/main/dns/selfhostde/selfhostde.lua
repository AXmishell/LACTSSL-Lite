-- lactssl-plugin-files: {"i18n.json":"4949dc83bc8759f33a166132ed4970d1bedcbc61ffda78658f07800e145851be","plugin.json":"8ebab12b1177ba12d0574769a8028329c96b8b526053ace1c43c2e9df2572d57"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "selfhostde",
  name = "SelfHost.(de|eu)",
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
            key = "selfhostde_username",
            label = "",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "selfhostde_password",
            label = "",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "selfhostde_records_mapping",
            label = "Records Mapping",
            required = true,
            type = "text",
          },
        },
        id = "selfhostde",
        name = "SelfHost.(de|eu)",
      },
    },
  },
}

local BASE_URL = "https://account.selfhost.de/cgi-bin/api.pl"

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function lower(value)
  return string.lower(strip_dot(value))
end

local function effective_domain(domain)
  local name = lower(domain)
  if string.sub(name, 1, 2) == "*." then return string.sub(name, 3) end
  return name
end

local function split(text, separator)
  local out = {}
  local start = 1
  while true do
    local index = string.find(text, separator, start, true)
    if not index then
      out[#out + 1] = string.sub(text, start)
      break
    end
    out[#out + 1] = string.sub(text, start, index - 1)
    start = index + #separator
  end
  return out
end

-- 解析 records mapping：<domain>:<id>[:<id>],<domain>:<id>...
local function parse_mapping(raw)
  local mapping = {}
  local text = string.gsub(trim(raw), "%s+", "")
  if text == "" then return nil, "selfhostde records mapping is required" end

  for _, line in ipairs(split(text, ",")) do
    if line ~= "" then
      local parts = split(line, ":")
      local domain = lower(parts[1] or "")
      if domain == "" or #parts < 2 then
        return nil, "selfhostde malformed records mapping: " .. line
      end
      if #parts > 3 then
        return nil, "selfhostde too many record IDs for one domain: " .. line
      end
      local ids = {}
      for index = 2, #parts do
        local id = trim(parts[index])
        if id == "" or not string.match(id, "^%d+$") then
          return nil, "selfhostde invalid record ID (" .. id .. ") for " .. domain
        end
        ids[#ids + 1] = id
      end
      mapping[domain] = ids
    end
  end

  if next(mapping) == nil then
    return nil, "selfhostde records mapping is empty"
  end
  return mapping
end

local function credentials(ctx)
  local cfg = (ctx and ctx.config) or {}
  local username = trim(lactssl.cfg.string(cfg, "selfhostde_username", ""))
  local password = trim(lactssl.cfg.string(cfg, "selfhostde_password", ""))
  if username == "" or password == "" then
    return nil, nil, "selfhostde username and password are required"
  end
  return username, password
end

local function describe(response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return body
end

-- 进程之间没有 lego 的 Seq 游标；用记录值的稳定散列在候选记录 ID 中挑选，
-- 使 present 与 cleanup 在不同进程里选中同一个记录。
local function pick_id(ctx, ids)
  if #ids == 1 then return ids[1] end
  local record = (ctx and ctx.record) or {}
  local seed = trim(record.value or "")
  if seed == "" then seed = trim(record.name or "") end
  if seed == "" then seed = "selfhostde" end
  local digest = lactssl.crypto.sha256(seed)
  local number = tonumber(string.sub(digest, 1, 8), 16) or 0
  return ids[(number % #ids) + 1]
end

local function lookup_id(ctx, mapping, fqdn)
  local domain = effective_domain(ctx.domain or "")
  local ids = mapping[domain]
  if not ids then ids = mapping[fqdn] end
  if not ids then
    return nil, "selfhostde record mapping not found for " .. domain
  end
  return pick_id(ctx, ids)
end

local function update_record(username, password, record_id, content)
  local response, err = lactssl.http.request({
    method = "GET",
    url = BASE_URL,
    query = {
      username = username,
      password = password,
      rid = record_id,
      content = content,
    },
    headers = { ["Accept"] = "text/plain" },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "selfhostde update record failed: " .. describe(response)
  end
  return true
end

function plugin.present(ctx)
  local username, password, credErr = credentials(ctx)
  if not username then return nil, credErr end

  local mapping, mappingErr = parse_mapping(lactssl.cfg.string((ctx and ctx.config) or {}, "selfhostde_records_mapping", ""))
  if not mapping then return nil, mappingErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)

  local record_id, idErr = lookup_id(ctx, mapping, fqdn)
  if not record_id then return nil, idErr end

  local ok, err = update_record(username, password, record_id, challenge.value)
  if not ok then return nil, err end
  return true
end

function plugin.cleanup(ctx)
  local username, password, credErr = credentials(ctx)
  if not username then return nil, credErr end

  local mapping, mappingErr = parse_mapping(lactssl.cfg.string((ctx and ctx.config) or {}, "selfhostde_records_mapping", ""))
  if not mapping then return nil, mappingErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)

  local record_id, idErr = lookup_id(ctx, mapping, fqdn)
  if not record_id then
    lactssl.log.debug("selfhostde: " .. tostring(idErr))
    return true
  end

  local ok, err = update_record(username, password, record_id, "empty")
  if not ok then return nil, err end
  return true
end

return plugin
