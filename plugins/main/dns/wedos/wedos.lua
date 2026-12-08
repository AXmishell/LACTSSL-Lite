-- lactssl-plugin-files: {"i18n.json":"8f7827fcea8d5e51c10ab7c68003b28c4e854b90f604badfe1821bc4937a9cbf","plugin.json":"b6a98367bdb007fd9a5e4aab5978896b50492aef01f5906c2018ca74fcf455f3"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "wedos",
  name = "WEDOS",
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
            key = "wedos_username",
            label = "Username",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "wedos_wapi_password",
            label = "Wapi Password",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "wedos",
        name = "WEDOS",
      },
    },
  },
}

local BASE_URL = "https://api.wedos.com/wapi/json"
local TTL = 300
local OK_CODE = 1000
local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://cloudflare-dns.com/dns-query",
}
local SECOND_LEVEL = {
  ["co.uk"] = true, ["org.uk"] = true, ["me.uk"] = true, ["ac.uk"] = true,
  ["com.au"] = true, ["net.au"] = true, ["org.au"] = true,
  ["co.jp"] = true, ["co.nz"] = true, ["co.za"] = true,
  ["com.cn"] = true, ["net.cn"] = true, ["org.cn"] = true, ["gov.cn"] = true,
  ["com.hk"] = true, ["com.tw"] = true, ["co.kr"] = true, ["com.sg"] = true,
  ["com.br"] = true, ["com.mx"] = true, ["com.tr"] = true, ["co.in"] = true,
  ["co.il"] = true, ["com.ar"] = true, ["com.pl"] = true, ["co.id"] = true,
  ["com.my"] = true, ["com.vn"] = true, ["co.th"] = true, ["com.ph"] = true,
}
local WEEKDAY = { Sun = 0, Mon = 1, Tue = 2, Wed = 3, Thu = 4, Fri = 5, Sat = 6 }

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function lower(value)
  return string.lower(strip_dot(value))
end

local function describe(response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return body
end

local function labels_of(name)
  local labels = {}
  for label in string.gmatch(name, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function soa_name(data)
  for _, key in ipairs({ "Answer", "Authority" }) do
    local records = data[key]
    if type(records) == "table" then
      for _, record in ipairs(records) do
        if tonumber(record.type or 0) == 6 and record.name then
          local owner = lower(record.name)
          if owner ~= "" then return owner end
        end
      end
    end
  end
  return nil
end

local function lookup_soa(name)
  for _, endpoint in ipairs(DOH_URLS) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = endpoint,
      query = { name = name, type = "SOA" },
      headers = { ["Accept"] = "application/dns-json" },
      timeout_ms = 8000,
    })
    if not err and response.ok then
      local data = lactssl.json.decode(response.body or "")
      if type(data) == "table" then
        local owner = soa_name(data)
        if owner then return owner end
      end
    end
  end
  return nil
end

local function zone_is_suffix(zone, fqdn)
  return zone ~= "" and (zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone))
end

local function guessed_zone(fqdn)
  local labels = labels_of(lower(fqdn))
  if #labels <= 2 then return table.concat(labels, ".") end
  local last_two = labels[#labels - 1] .. "." .. labels[#labels]
  if SECOND_LEVEL[last_two] and #labels >= 3 then
    return labels[#labels - 2] .. "." .. last_two
  end
  return last_two
end

local function find_zone(fqdn)
  local owner = lookup_soa(fqdn)
  if owner and zone_is_suffix(owner, fqdn) then return owner end
  local labels = labels_of(fqdn)
  for index = 2, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    owner = lookup_soa(candidate)
    if owner and zone_is_suffix(owner, candidate) then return owner end
  end
  return guessed_zone(fqdn)
end

local function subdomain(fqdn, zone)
  local name = lower(fqdn)
  if name == zone then return "" end
  local suffix = "." .. zone
  if string.sub(name, -#suffix) == suffix then
    return string.sub(name, 1, #name - #suffix)
  end
  return name
end

-- WAPI 认证串：sha1(user + sha1(password) + 当前捷克小时)。
local function czech_hour()
  local now = lactssl.time.now()
  local month = tonumber(lactssl.time.format_utc(now, "01")) or 1
  local hour = tonumber(lactssl.time.format_utc(now, "15")) or 0

  if month < 3 or month > 10 then
    return (hour + 1) % 24
  end
  if month > 3 and month < 10 then
    return (hour + 2) % 24
  end

  -- 3 月/10 月：切换点是当月最后一个周日 01:00 UTC。
  local day = tonumber(lactssl.time.format_utc(now, "02")) or 1
  local weekday = WEEKDAY[lactssl.time.format_utc(now, "Mon")] or 0
  local next_sunday = day + ((7 - weekday) % 7)
  local last_sunday = next_sunday
  if last_sunday > 31 then last_sunday = last_sunday - 7 end

  local before_transition = day < last_sunday or (day == last_sunday and hour < 1)
  if month == 3 then
    if before_transition then return (hour + 1) % 24 end
    return (hour + 2) % 24
  end
  -- 10 月：切换后回到冬令时。
  if before_transition then return (hour + 2) % 24 end
  return (hour + 1) % 24
end

local function credentials(ctx)
  local cfg = (ctx and ctx.config) or {}
  local user = trim(lactssl.cfg.string(cfg, "wedos_username", ""))
  local password = trim(lactssl.cfg.string(cfg, "wedos_wapi_password", ""))
  if user == "" or password == "" then
    return nil, "wedos: wedos_username and wedos_wapi_password are required"
  end
  return user, password
end

local function auth_token(user, password)
  local inner = lactssl.crypto.sha1(password)
  return lactssl.crypto.sha1(user .. inner .. string.format("%02d", czech_hour()))
end

local function call(ctx, command, data)
  local user, password = credentials(ctx)
  if not user then return nil, password end

  local payload = lactssl.json.encode({
    request = {
      user = user,
      auth = auth_token(user, password),
      command = command,
      data = data,
    },
  })

  local response, err = lactssl.http.request({
    method = "POST",
    url = BASE_URL,
    form = { request = payload },
    headers = { ["Accept"] = "application/json" },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "wedos: " .. command .. " failed: " .. describe(response)
  end

  local decoded, decodeErr = lactssl.json.decode(response.body or "")
  if decodeErr or type(decoded) ~= "table" then
    return nil, "wedos: " .. command .. " returned invalid JSON"
  end
  local envelope = decoded.response or {}
  local code = tonumber(envelope.code or 0) or 0
  if code ~= OK_CODE then
    return nil, "wedos: " .. command .. " failed: " .. tostring(code) .. ": " .. tostring(envelope.result or "")
  end
  return envelope.data or {}
end

local function rows_of(data)
  local rows = data and data.row or nil
  if type(rows) ~= "table" then return {} end
  if rows[1] == nil and rows.row ~= nil then return rows.row end
  return rows
end

local function commit(ctx, zone)
  local _, err = call(ctx, "dns-domain-commit", { name = zone })
  if err then return nil, err end
  return true
end

local function find_row(rows, name, value)
  for _, row in ipairs(rows) do
    if string.upper(tostring(row.rdtype or "")) == "TXT"
      and tostring(row.name or "") == name
      and tostring(row.rdata or "") == value then
      return row
    end
  end
  return nil
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)
  local name = subdomain(fqdn, zone)

  local data, err = call(ctx, "dns-rows-list", { domain = zone })
  if err then return nil, err end
  local existing = find_row(rows_of(data), name, challenge.value)

  local payload = { domain = zone, ttl = TTL, type = "TXT", rdata = challenge.value }
  local command = "dns-row-add"
  if existing and existing.ID ~= nil then
    command = "dns-row-update"
    payload.row_id = tostring(existing.ID)
  else
    payload.name = name
  end

  _, err = call(ctx, command, payload)
  if err then return nil, err end
  return commit(ctx, zone)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)
  local name = subdomain(fqdn, zone)

  local data, err = call(ctx, "dns-rows-list", { domain = zone })
  if err then return nil, err end

  local changed = false
  for _, row in ipairs(rows_of(data)) do
    if string.upper(tostring(row.rdtype or "")) == "TXT"
      and tostring(row.name or "") == name
      and tostring(row.rdata or "") == challenge.value
      and row.ID ~= nil then
      local _, delErr = call(ctx, "dns-row-delete", {
        domain = zone,
        row_id = tostring(row.ID),
      })
      if delErr then return nil, delErr end
      changed = true
    end
  end

  if changed then return commit(ctx, zone) end
  return true
end

return plugin
