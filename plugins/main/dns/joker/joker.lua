-- lactssl-plugin-files: {"i18n.json":"a218900862684cccb24271b60ce96e02c4d7eca74a97cbf39290b3fb19c4bf0d","plugin.json":"51f3f9c394fd4cb5e4458e20284f46d2edf5c13be32901cfe305a5c6f6535e8d"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "joker",
  name = "Joker",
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
            key = "joker_api_mode",
            label = "API Mode",
            type = "text",
          },
          {
            key = "joker_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            type = "password",
          },
          {
            key = "joker_username",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "joker_password",
            label = "",
            label_key = "meta.field.password.label",
            type = "password",
          },
        },
        id = "joker",
        name = "Joker",
      },
    },
  },
}

local TTL = 120
local dmapi_base = "https://dmapi.joker.com/request/"
local svc_url = "https://svc.joker.com/nic/replace"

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
  return nil, "joker could not find zone for " .. trim_dot(fqdn)
end

local function mode_of(ctx)
  local mode = lactssl.util.upper(lactssl.cfg.string(ctx.config or {}, "joker_api_mode", "DMAPI"))
  if mode == "SVC" then return "SVC" end
  return "DMAPI"
end

-- DMAPI answers with "Header: value" lines, a blank line, then the payload.
local function parse_dmapi(body)
  local headerPart, content = string.match(body or "", "^(.-)\r?\n\r?\n(.*)$")
  if not headerPart then
    headerPart, content = body or "", ""
  end
  local headers = {}
  for line in string.gmatch(headerPart, "[^\r\n]+") do
    local key, value = string.match(line, "^([%w%-_]+):%s*(.*)$")
    if key then headers[lower(key)] = lactssl.util.trim(value) end
  end
  return {
    status = tonumber(headers["status-code"] or "") or -1,
    status_text = headers["status-text"] or "",
    auth_sid = headers["auth-sid"] or "",
    headers = headers,
    body = content or "",
  }
end

local function dmapi_request(ctx, command, values, sid)
  local form = {}
  for key, value in pairs(values or {}) do form[key] = value end
  if sid and sid ~= "" then form["auth-sid"] = sid end
  local response, err = lactssl.http.request({
    method = "POST",
    url = dmapi_base .. command,
    form = form,
    headers = { ["Accept"] = "*/*" },
    timeout_ms = 60000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "joker DMAPI HTTP " .. tostring(response.status) .. ": "
      .. lactssl.util.truncate_utf8(response.body or "", 300)
  end
  return parse_dmapi(response.body or "")
end

local function dmapi_error(data, what)
  local text = data.status_text
  if text == "" then text = data.body or "" end
  return "joker " .. what .. " failed (status " .. tostring(data.status) .. "): "
    .. lactssl.util.truncate_utf8(text, 300)
end

local function dmapi_login(ctx, cfg)
  local values = {}
  if cfg.apiKey ~= "" then
    values["api-key"] = cfg.apiKey
  elseif cfg.username ~= "" and cfg.password ~= "" then
    values.username = cfg.username
    values.password = cfg.password
  else
    return nil, "joker requires an API key or username and password"
  end
  local data, err = dmapi_request(ctx, "login", values, nil)
  if not data then return nil, err end
  if data.auth_sid == "" then
    return nil, "joker login did not return a session id: " .. tostring(data.status_text)
  end
  return data.auth_sid
end

local function dmapi_logout(ctx, sid)
  if not sid or sid == "" then return end
  pcall(function() dmapi_request(ctx, "logout", {}, sid) end)
end

local function fix_txt_line(line)
  local fields = {}
  for field in string.gmatch(line, "%S+") do fields[#fields + 1] = field end
  if #fields < 6 or fields[2] ~= "TXT" then return line end
  if string.sub(fields[4] or "", 1, 1) == '"' and fields[5] == '"' then
    fields[4] = lactssl.util.trim(fields[4]) .. '"'
    table.remove(fields, 5)
  end
  return table.concat(fields, " ")
end

local function zone_lines(zone)
  local lines = {}
  for line in string.gmatch(zone .. "\n", "(.-)\n") do lines[#lines + 1] = line end
  return lines
end

local function add_txt_entry(zone, relative, value)
  local lines = {}
  for _, line in ipairs(zone_lines(zone)) do
    lines[#lines + 1] = fix_txt_line(line)
  end
  while #lines > 0 and lactssl.util.trim(lines[#lines]) == "" do
    table.remove(lines)
  end
  lines[#lines + 1] = string.format('%s TXT 0 "%s" %d', relative, value, TTL)
  return lactssl.util.trim(table.concat(lines, "\n"))
end

local function remove_txt_entry(zone, relative)
  local prefix = relative .. " TXT 0 "
  local lines = {}
  local modified = false
  for _, line in ipairs(zone_lines(zone)) do
    if string.sub(line, 1, #prefix) == prefix then
      modified = true
    else
      lines[#lines + 1] = line
    end
  end
  return lactssl.util.trim(table.concat(lines, "\n")), modified
end

local function dmapi_change(ctx, cfg, zone, relative, challenge, clear)
  local sid, loginErr = dmapi_login(ctx, cfg)
  if not sid then return nil, loginErr end

  local result, actionErr = nil, nil
  local data, getErr = dmapi_request(ctx, "dns-zone-get", { domain = zone }, sid)
  if not data then
    actionErr = getErr
  elseif data.status ~= 0 then
    actionErr = dmapi_error(data, "dns-zone-get")
  else
    local updated, modified
    if clear then
      updated, modified = remove_txt_entry(data.body, relative)
    else
      updated, modified = add_txt_entry(data.body, relative, challenge.value), true
    end
    if modified then
      local put, putErr = dmapi_request(ctx, "dns-zone-put", {
        domain = zone,
        zone = updated,
      }, sid)
      if not put then
        actionErr = putErr
      elseif put.status ~= 0 then
        actionErr = dmapi_error(put, "dns-zone-put")
      else
        result = true
      end
    else
      result = true
    end
  end

  dmapi_logout(ctx, sid)
  if actionErr then return nil, actionErr end
  return result or true
end

local function svc_change(ctx, cfg, zone, relative, challenge, clear)
  if cfg.username == "" or cfg.password == "" then
    return nil, "joker SVC mode requires username and password"
  end
  local response, err = lactssl.http.request({
    method = "POST",
    url = svc_url,
    form = {
      username = cfg.username,
      password = cfg.password,
      zone = zone,
      label = relative,
      type = "TXT",
      value = clear and "" or challenge.value,
    },
    headers = { ["Accept"] = "*/*" },
    timeout_ms = 60000,
  })
  if err then return nil, err end
  local body = response.body or ""
  if response.status == 200 and string.sub(body, 1, 2) == "OK" then
    return true
  end
  if clear and response.status == 404 then return true end
  return nil, "joker SVC " .. (clear and "delete" or "add") .. " failed: HTTP "
    .. tostring(response.status) .. ": " .. lactssl.util.truncate_utf8(body, 300)
end

local function change(ctx, clear)
  local cfg = {
    apiKey = lactssl.cfg.string(ctx.config or {}, "joker_api_key", ""),
    username = lactssl.cfg.string(ctx.config or {}, "joker_username", ""),
    password = lactssl.cfg.string(ctx.config or {}, "joker_password", ""),
  }
  local mode = mode_of(ctx)
  if mode == "SVC" then
    if cfg.username == "" or cfg.password == "" then
      return nil, "joker SVC mode requires username and password"
    end
  elseif cfg.apiKey == "" and (cfg.username == "" or cfg.password == "") then
    return nil, "joker requires an API key or username and password"
  end

  local challenge = lactssl.record.get(ctx)
  local fqdn = trim_dot(challenge.fqdn)
  local zone, zoneErr = find_zone(fqdn)
  if not zone then return nil, zoneErr end
  if lower(fqdn) == zone then
    return nil, "joker challenge FQDN must be inside a zone"
  end
  local relative = string.sub(fqdn, 1, #fqdn - #zone - 1)

  if mode_of(ctx) == "SVC" then
    return svc_change(ctx, cfg, zone, relative, challenge, clear)
  end
  return dmapi_change(ctx, cfg, zone, relative, challenge, clear)
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, true) end

return plugin
