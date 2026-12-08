-- lactssl-plugin-files: {"i18n.json":"ac1fe2142a6a947dbd1fb4129efa367055f345a1ccaa8fc16a1de90e75fdf93f","plugin.json":"554fa1ec0b6391fc4bcf6a69fe9f718968a8a3ba45aff27d2653593c3ce4eb10"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "nicmanager",
  name = "Nicmanager",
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
            key = "nicmanager_api_password",
            label = "",
            label_key = "meta.field.password.label",
            secret = true,
            type = "password",
          },
          {
            key = "nicmanager_api_mode",
            label = "Mode",
            type = "text",
          },
          {
            key = "nicmanager_api_username",
            label = "",
            label_key = "meta.field.username.label",
            type = "text",
          },
          {
            key = "nicmanager_api_login",
            label = "Login",
            type = "text",
          },
          {
            key = "nicmanager_api_email",
            label = "",
            label_key = "meta.field.email.label",
            type = "text",
          },
          {
            key = "nicmanager_api_otp",
            label = "Otp",
            type = "text",
          },
        },
        id = "nicmanager",
        name = "Nicmanager",
      },
    },
  },
}

local base_url = "https://api.nicmanager.com/v1"
local ttl = 900
local doh_urls = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://cloudflare-dns.com/dns-query",
}
local second_level = {
  ["co.uk"] = true, ["org.uk"] = true, ["me.uk"] = true,
  ["com.au"] = true, ["net.au"] = true, ["org.au"] = true,
  ["co.jp"] = true, ["co.nz"] = true, ["co.za"] = true,
  ["com.cn"] = true, ["net.cn"] = true, ["org.cn"] = true, ["gov.cn"] = true,
  ["com.hk"] = true, ["com.tw"] = true, ["co.kr"] = true, ["com.sg"] = true,
  ["com.mx"] = true, ["com.tr"] = true, ["co.in"] = true, ["co.il"] = true,
  ["com.ar"] = true, ["com.pl"] = true, ["co.id"] = true, ["com.my"] = true,
  ["com.vn"] = true, ["co.th"] = true, ["com.ph"] = true, ["com.br"] = true,
}

local function unfqdn(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return "HTTP " .. tostring(response and response.status or 0) .. " " .. lactssl.util.truncate_utf8(text, 300)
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
          local owner = lower(unfqdn(tostring(record.name)))
          if owner ~= "" then return owner end
        end
      end
    end
  end
  return nil
end

local function lookup_soa(name)
  for _, url in ipairs(doh_urls) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = url,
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

local function guessed_zone(fqdn)
  local labels = labels_of(lower(unfqdn(fqdn)))
  if #labels <= 2 then return table.concat(labels, ".") end
  local last_two = labels[#labels - 1] .. "." .. labels[#labels]
  if second_level[last_two] and #labels >= 3 then
    return labels[#labels - 2] .. "." .. last_two
  end
  return last_two
end

local function zone_is_suffix(zone, fqdn)
  return #labels_of(zone) >= 2 and (zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone))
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

local function credentials(ctx)
  local cfg = ctx.config or {}
  local password = lactssl.cfg.string(cfg, "nicmanager_api_password", "")
  if password == "" then return nil, "nicmanager: nicmanager_api_password is required" end

  local email = lactssl.cfg.string(cfg, "nicmanager_api_email", "")
  local login = lactssl.cfg.string(cfg, "nicmanager_api_login", "")
  local username = lactssl.cfg.string(cfg, "nicmanager_api_username", "")

  local basicUser
  if email ~= "" then
    basicUser = email
  elseif login ~= "" and username ~= "" then
    basicUser = login .. "." .. username
  else
    return nil, "nicmanager: nicmanager_api_email or nicmanager_api_login with nicmanager_api_username is required"
  end

  local mode = lactssl.cfg.string(cfg, "nicmanager_api_mode", "")
  if mode == "" then mode = "anycast" end

  return {
    user = basicUser,
    password = password,
    otp = lactssl.cfg.string(cfg, "nicmanager_api_otp", ""),
    mode = mode,
  }
end

local function request(ctx, method, path, options)
  local creds, err = credentials(ctx)
  if not creds then return nil, err end

  local headers = {
    ["Accept"] = "application/json",
    ["Authorization"] = lactssl.util.basic_auth(creds.user, creds.password),
  }
  if creds.otp ~= "" then
    local code, otpErr = lactssl.otp.totp(creds.otp, 6, 30)
    if not code then return nil, "nicmanager: invalid OTP secret: " .. tostring(otpErr) end
    headers["X-Auth-Token"] = code
  end

  options = options or {}
  options.method = method
  options.url = base_url .. "/" .. lactssl.encoding.url_path_escape(creds.mode) .. path
  options.headers = headers
  options.timeout_ms = options.timeout_ms or 30000
  return lactssl.http.request(options)
end

local function get_zone(ctx, name)
  local response, err = request(ctx, "GET", "/" .. lactssl.encoding.url_path_escape(name))
  if err then return nil, err end
  if not response.ok then return nil, response end
  local data = lactssl.json.decode(response.body or "")
  if type(data) ~= "table" then return nil, "nicmanager: invalid zone response" end
  return data
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zoneName = find_zone(fqdn)

  local zone, zoneErr = get_zone(ctx, zoneName)
  if not zone then
    if type(zoneErr) == "table" then
      return nil, "nicmanager: get zone failed: " .. describe(zoneErr)
    end
    return nil, zoneErr
  end

  local target = tostring(zone.name or zoneName)
  local response, err = request(ctx, "POST",
    "/" .. lactssl.encoding.url_path_escape(target) .. "/records", {
      json = { name = fqdn, type = "TXT", ttl = ttl, value = challenge.value },
    })
  if err then return nil, err end
  if not response.ok then return nil, "nicmanager: create record failed: " .. describe(response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zoneName = find_zone(fqdn)

  local zone, zoneErr = get_zone(ctx, zoneName)
  if not zone then
    if type(zoneErr) == "table" and zoneErr.status == 404 then return true end
    if type(zoneErr) == "table" then
      return nil, "nicmanager: get zone failed: " .. describe(zoneErr)
    end
    return nil, zoneErr
  end

  local target = tostring(zone.name or zoneName)
  for _, record in ipairs(zone.records or {}) do
    if lower(tostring(record.type or "")) == "txt"
      and lower(unfqdn(tostring(record.name or ""))) == lower(fqdn)
      and tostring(record.content or "") == challenge.value
      and record.id ~= nil then
      local deleted, deleteErr = request(ctx, "DELETE",
        "/" .. lactssl.encoding.url_path_escape(target)
          .. "/records/" .. lactssl.encoding.url_path_escape(tostring(record.id)))
      if deleteErr then return nil, deleteErr end
      if not deleted.ok and deleted.status ~= 404 then
        return nil, "nicmanager: delete record failed: " .. describe(deleted)
      end
    end
  end
  return true
end

return plugin
