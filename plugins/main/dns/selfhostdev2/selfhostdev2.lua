-- lactssl-plugin-files: {"i18n.json":"ed85798a35146cc79f06f953926e102360a7dc63c65cf438dcd393bf0f14651f","plugin.json":"b9632c86a70168aebe0c367a74ff3b9b66d714788a8cf9a699019ca27be5c12f"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "selfhostdev2",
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
            key = "selfhostdev2_api_keys",
            label = "API keys mapping with domains (ex: example.com:xx.yy,example.org:ww.zz).",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "selfhostdev2_records_mapping",
            label = "Record IDs mapping with domains (ex: example.com:123:456,example.org:789,foo.example.com:147).",
            required = true,
            type = "text",
          },
        },
        id = "selfhostdev2",
        name = "SelfHost.(de|eu)",
      },
    },
  },
}

local BASE_URL = "https://my.selfhost.de/cgi-bin/dns-api.pl"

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
  if text == "" then return nil, "selfhostdev2 records mapping is required" end

  for _, line in ipairs(split(text, ",")) do
    if line ~= "" then
      local parts = split(line, ":")
      local domain = lower(parts[1] or "")
      if domain == "" or #parts < 2 then
        return nil, "selfhostdev2 malformed records mapping: " .. line
      end
      if #parts > 3 then
        return nil, "selfhostdev2 too many record IDs for one domain: " .. line
      end
      local ids = {}
      for index = 2, #parts do
        local id = trim(parts[index])
        if id == "" or not string.match(id, "^%d+$") then
          return nil, "selfhostdev2 invalid record ID (" .. id .. ") for " .. domain
        end
        ids[#ids + 1] = id
      end
      mapping[domain] = ids
    end
  end

  if next(mapping) == nil then
    return nil, "selfhostdev2 records mapping is empty"
  end
  return mapping
end

-- 解析 API key 映射：<domain>:<key_id>.<secret>,<domain>:<key>
local function parse_credentials(raw)
  local credentials = {}
  local text = trim(raw)
  if text == "" then return nil, "selfhostdev2 API keys are required" end

  for _, line in ipairs(split(text, ",")) do
    line = trim(line)
    if line ~= "" then
      local index = string.find(line, ":", 1, true)
      if not index then
        return nil, "selfhostdev2 malformed API key entry: " .. line
      end
      local domain = lower(string.sub(line, 1, index - 1))
      local key = trim(string.sub(line, index + 1))
      if domain == "" or key == "" then
        return nil, "selfhostdev2 malformed API key entry: " .. line
      end
      credentials[domain] = key
    end
  end

  if next(credentials) == nil then
    return nil, "selfhostdev2 API keys are empty"
  end
  return credentials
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
  if seed == "" then seed = "selfhostdev2" end
  local digest = lactssl.crypto.sha256(seed)
  local number = tonumber(string.sub(digest, 1, 8), 16) or 0
  return ids[(number % #ids) + 1]
end

local function lookup_id(ctx, mapping, fqdn)
  local domain = effective_domain(ctx.domain or "")
  local ids = mapping[domain]
  if not ids then ids = mapping[fqdn] end
  if not ids then
    return nil, "selfhostdev2 record mapping not found for " .. domain
  end
  return pick_id(ctx, ids)
end

local function candidates(domain)
  local name = lower(domain)
  local out = {}
  local start = 1
  while true do
    local candidate = string.sub(name, start)
    if candidate == "" then break end
    out[#out + 1] = candidate
    local dot = string.find(name, ".", start, true)
    if not dot then break end
    start = dot + 1
  end
  return out
end

local function lookup_api_key(credentials, domain)
  for _, candidate in ipairs(candidates(domain)) do
    local key = credentials[candidate]
    if key then return key end
  end
  return nil, "selfhostdev2 no API key found for " .. lower(domain)
end

local function update_record(api_key, action, record_id, content)
  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE_URL,
    headers = { ["Accept"] = "application/json" },
    json = {
      api_key = api_key,
      action = action,
      record_id = tonumber(record_id) or record_id,
      content = content,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "selfhostdev2 " .. action .. " failed: " .. describe(response)
  end
  return true
end

local function prepare(ctx)
  local cfg = (ctx and ctx.config) or {}
  local credentials, credErr = parse_credentials(lactssl.cfg.string(cfg, "selfhostdev2_api_keys", ""))
  if not credentials then return nil, credErr end
  local mapping, mappingErr = parse_mapping(lactssl.cfg.string(cfg, "selfhostdev2_records_mapping", ""))
  if not mapping then return nil, mappingErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)

  local record_id, idErr = lookup_id(ctx, mapping, fqdn)
  if not record_id then return nil, idErr end

  local api_key, keyErr = lookup_api_key(credentials, effective_domain(ctx.domain or ""))
  if not api_key then return nil, keyErr end

  return {
    api_key = api_key,
    record_id = record_id,
    value = challenge.value,
    fqdn = fqdn,
  }
end

function plugin.present(ctx)
  local state, err = prepare(ctx)
  if not state then return nil, err end
  local ok, updateErr = update_record(state.api_key, "present", state.record_id, state.value)
  if not ok then return nil, updateErr end
  return true
end

function plugin.cleanup(ctx)
  local state, err = prepare(ctx)
  if not state then
    lactssl.log.debug("selfhostdev2: " .. tostring(err))
    return true
  end
  local ok, updateErr = update_record(state.api_key, "cleanup", state.record_id, state.value)
  if not ok then return nil, updateErr end
  return true
end

return plugin
