-- lactssl-plugin-files: {"i18n.json":"a71988e86cfabcaef9dd0964b63b7031c140eca2ee330f0db94a5eb5a66b362d","plugin.json":"f510a7ac17fcacbba82f7f6080da590929b30faf806647c6915662aa1c427653"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "inwx",
  name = "INWX",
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
            key = "inwx_sandbox",
            label = "Sandbox",
            type = "text",
          },
          {
            key = "inwx_username",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "inwx_password",
            label = "",
            label_key = "meta.field.password.label",
            type = "password",
          },
          {
            key = "inwx_shared_secret",
            label = "Shared Secret",
            type = "password",
          },
        },
        id = "inwx",
        name = "INWX",
      },
    },
  },
}

local TTL = 300
local live_url = "https://api.domrobot.com/xmlrpc/"
local sandbox_url = "https://api.ote.domrobot.com/xmlrpc/"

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
  return nil, "inwx could not find zone for " .. trim_dot(fqdn)
end

local function truthy(value)
  local text = lower(lactssl.util.trim(value or ""))
  return text == "true" or text == "1" or text == "yes" or text == "on"
end

local function base_url(ctx)
  if truthy(lactssl.cfg.string(ctx.config or {}, "inwx_sandbox", "")) then
    return sandbox_url
  end
  return live_url
end

local function xml_escape(value)
  local text = tostring(value or "")
  text = string.gsub(text, "&", "&amp;")
  text = string.gsub(text, "<", "&lt;")
  text = string.gsub(text, ">", "&gt;")
  text = string.gsub(text, '"', "&quot;")
  text = string.gsub(text, "'", "&apos;")
  return text
end

local function xml_unescape(value)
  local text = tostring(value or "")
  text = string.gsub(text, "&#(%d+);", function(code)
    local number = tonumber(code)
    if number and number >= 0 and number <= 255 then
      return string.char(number)
    end
    return ""
  end)
  text = string.gsub(text, "&lt;", "<")
  text = string.gsub(text, "&gt;", ">")
  text = string.gsub(text, "&quot;", '"')
  text = string.gsub(text, "&apos;", "'")
  text = string.gsub(text, "&amp;", "&")
  return text
end

local function rpc_body(method, args)
  local members = {}
  local hasLang = false
  for _, arg in ipairs(args or {}) do
    if arg.name == "lang" then hasLang = true end
    local tag = arg.type == "int" and "int" or "string"
    members[#members + 1] = "<member><name>" .. xml_escape(arg.name) .. "</name><value><"
      .. tag .. ">" .. xml_escape(arg.value) .. "</" .. tag .. "></value></member>"
  end
  if #members > 0 and not hasLang then
    members[#members + 1] = "<member><name>lang</name><value><string>en</string></value></member>"
  end
  return '<?xml version="1.0"?><methodCall><methodName>' .. method
    .. '</methodName><params><param><value><struct>'
    .. table.concat(members) .. "</struct></value></param></params></methodCall>"
end

local function scalar(xml, name)
  local start = string.find(xml, "<name>" .. name .. "</name>", 1, true)
  if not start then return nil end
  local tail = string.sub(xml, start)
  local valueStart = string.find(tail, "<value>", 1, true)
  if not valueStart then return nil end
  local fragment = string.sub(tail, valueStart)
  local _, inner = string.match(fragment, "^(<value>%s*<[%w]+>)([^<]*)")
  if inner then return xml_unescape(inner) end
  local plain = string.match(fragment, "^<value>([^<]*)</value>")
  if plain ~= nil then return xml_unescape(plain) end
  return nil
end

-- Collect first-level <struct> blocks inside a fragment.
local function struct_blocks(xml)
  local blocks = {}
  local pos = 1
  local depth = 0
  local start = nil
  while true do
    local openAt = string.find(xml, "<struct>", pos, true)
    local closeAt = string.find(xml, "</struct>", pos, true)
    if not openAt and not closeAt then break end
    if openAt and (not closeAt or openAt < closeAt) then
      if depth == 0 then start = openAt end
      depth = depth + 1
      pos = openAt + 8
    else
      depth = depth - 1
      if depth == 0 and start then
        blocks[#blocks + 1] = string.sub(xml, start, closeAt + 8)
        start = nil
      end
      if depth < 0 then depth = 0 end
      pos = closeAt + 9
    end
  end
  return blocks
end

local function records_of(xml)
  local marker = string.find(xml, "<name>record</name>", 1, true)
  if not marker then return {} end
  local records = {}
  for _, block in ipairs(struct_blocks(string.sub(xml, marker))) do
    local id = scalar(block, "id")
    if id and id ~= "" then
      records[#records + 1] = {
        id = id,
        content = scalar(block, "content") or "",
        name = scalar(block, "name") or "",
        type = scalar(block, "type") or "",
      }
    end
  end
  return records
end

-- Keep only cookie pairs (drop Path/Expires attributes) from Set-Cookie headers.
local function session_cookie(headers)
  local raw = (headers or {})["set-cookie"] or ""
  local cookies = {}
  for part in string.gmatch(raw, "[^,]+") do
    local name, value = string.match(part, "^%s*([%w_%-%.]+)=([^;]+)")
    if name then cookies[#cookies + 1] = name .. "=" .. lactssl.util.trim(value) end
  end
  return table.concat(cookies, "; ")
end

local function rpc(ctx, method, args, cookie)
  local headers = { ["Accept"] = "text/xml" }
  if cookie and cookie ~= "" then headers["Cookie"] = cookie end
  local response, err = lactssl.http.request({
    method = "POST",
    url = base_url(ctx),
    headers = headers,
    body = rpc_body(method, args),
    content_type = "text/xml",
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local xml = response.body or ""
  local data = {
    code = tonumber(scalar(xml, "code") or "") or 0,
    message = scalar(xml, "msg") or "",
    tfa = scalar(xml, "tfa") or "",
    xml = xml,
  }
  if not response.ok then
    return nil, "inwx API HTTP " .. tostring(response.status) .. ": "
      .. string.sub(xml, 1, 300)
  end
  return data, nil, response
end

local function credentials(ctx)
  local cfg = ctx.config or {}
  local username = lactssl.cfg.string(cfg, "inwx_username", "")
  local password = lactssl.cfg.string(cfg, "inwx_password", "")
  if username == "" or password == "" then
    return nil, "inwx username and password are required"
  end
  return { username = username, password = password,
    sharedSecret = lactssl.cfg.string(cfg, "inwx_shared_secret", "") }
end

local function login(ctx, cred)
  local data, err, response = rpc(ctx, "account.login", {
    { name = "user", value = cred.username, type = "string" },
    { name = "pass", value = cred.password, type = "string" },
  })
  if not data then return nil, err end
  if data.code < 1000 or data.code > 1500 then
    return nil, "inwx login failed (" .. tostring(data.code) .. "): " .. data.message
  end
  local cookie = session_cookie(response and response.headers or {})
  if data.tfa == "GOOGLE-AUTH" then
    if cred.sharedSecret == "" then
      return nil, "inwx two-factor authentication requires a shared secret"
    end
    local code, otpErr = lactssl.otp.totp(cred.sharedSecret, 6, 30)
    if otpErr then return nil, "inwx TOTP: " .. tostring(otpErr) end
    local unlocked, unlockErr = rpc(ctx, "account.unlock", {
      { name = "tan", value = code, type = "string" },
    }, cookie)
    if not unlocked then return nil, unlockErr end
    if unlocked.code < 1000 or unlocked.code > 1500 then
      return nil, "inwx two-factor authentication failed (" .. tostring(unlocked.code)
        .. "): " .. unlocked.message
    end
  end
  return cookie
end

local function logout(ctx, cookie)
  if not cookie or cookie == "" then return end
  pcall(function() rpc(ctx, "account.logout", {}, cookie) end)
end

local function change(ctx, clear)
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end
  local challenge = lactssl.record.get(ctx)
  local fqdn = trim_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(fqdn)
  if not zone then return nil, zoneErr end
  if lower(fqdn) == zone then
    return nil, "inwx challenge FQDN must be inside a zone"
  end
  local relative = string.sub(fqdn, 1, #fqdn - #zone - 1)

  local cookie, loginErr = login(ctx, cred)
  if not cookie then return nil, loginErr end

  local result, actionErr = nil, nil
  if clear then
    local info, infoErr = rpc(ctx, "nameserver.info", {
      { name = "domain", value = zone, type = "string" },
      { name = "name", value = relative, type = "string" },
      { name = "type", value = "TXT", type = "string" },
    }, cookie)
    if not info then
      actionErr = infoErr
    elseif info.code < 1000 or info.code > 1500 then
      if string.find(lower(info.message), "not found", 1, true) then
        result = true
      else
        actionErr = "inwx nameserver.info failed (" .. tostring(info.code) .. "): " .. info.message
      end
    else
      local recordID = nil
      for _, record in ipairs(records_of(info.xml)) do
        if record.content == challenge.value then
          recordID = record.id
          break
        end
      end
      if not recordID then
        result = true
      else
        local deleted, deleteErr = rpc(ctx, "nameserver.deleteRecord", {
          { name = "id", value = recordID, type = "string" },
        }, cookie)
        if not deleted then
          actionErr = deleteErr
        elseif deleted.code < 1000 or deleted.code > 1500 then
          if string.find(lower(deleted.message), "not found", 1, true) then
            result = true
          else
            actionErr = "inwx deleteRecord failed (" .. tostring(deleted.code) .. "): "
              .. deleted.message
          end
        else
          result = true
        end
      end
    end
  else
    local created, createErr = rpc(ctx, "nameserver.createRecord", {
      { name = "domain", value = zone, type = "string" },
      { name = "name", value = relative, type = "string" },
      { name = "type", value = "TXT", type = "string" },
      { name = "content", value = challenge.value, type = "string" },
      { name = "ttl", value = tostring(TTL), type = "int" },
    }, cookie)
    if not created then
      actionErr = createErr
    elseif created.code < 1000 or created.code > 1500 then
      if created.message == "Object exists" then
        result = true
      else
        actionErr = "inwx createRecord failed (" .. tostring(created.code) .. "): " .. created.message
      end
    else
      result = true
    end
  end

  logout(ctx, cookie)
  if actionErr then return nil, actionErr end
  return result or true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, true) end

return plugin
