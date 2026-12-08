-- lactssl-plugin-files: {"i18n.json":"c6e89fcfc91f3fd80ad930fa3ab5142c684be7fe63ed2aaf8dd4f90a6a83922b","plugin.json":"272af4ae9a44538ae101c975198420cd24ed4eb1a62bd91f181f1220e2cb48bb"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "webnamesca",
  name = "webnames.ca",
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
            key = "webnamesca_api_user",
            label = "Username",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "webnamesca_api_key",
            label = "Key",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "webnamesca",
        name = "webnames.ca",
      },
    },
  },
}

local BASE_URL = "https://www.webnames.ca/_/APICore"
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

local function credentials(ctx)
  local cfg = (ctx and ctx.config) or {}
  local user = lactssl.cfg.string(cfg, "webnamesca_api_user", "")
  local key = lactssl.cfg.string(cfg, "webnamesca_api_key", "")
  if trim(user) == "" or trim(key) == "" then
    return nil, "webnamesca: webnamesca_api_user and webnamesca_api_key are required"
  end
  return trim(user), trim(key)
end

local function call(ctx, method, action, zone, host, value)
  local user, key_or_err = credentials(ctx)
  if not user then return nil, key_or_err end

  local response, err = lactssl.http.request({
    method = method,
    url = BASE_URL .. "/domains/" .. lactssl.encoding.url_path_escape(zone) .. "/" .. action,
    query = { hostName = host, txt = value },
    headers = {
      ["Accept"] = "application/json",
      ["API-User"] = user,
      ["API-Key"] = key_or_err,
    },
    timeout_ms = 30000,
  })
  return response, err
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)

  local response, err = call(ctx, "POST", "add-txt-record", zone, fqdn, challenge.value)
  if err then return nil, err end
  if not response.ok then
    return nil, "webnamesca: add TXT record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)

  local response, err = call(ctx, "DELETE", "delete-txt-record", zone, fqdn, challenge.value)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    -- 重复清理时服务端可能返回“记录不存在”，按成功处理保持幂等。
    local body = lower(response.body or "")
    if string.find(body, "not found", 1, true) or string.find(body, "does not exist", 1, true) then
      return true
    end
    return nil, "webnamesca: delete TXT record failed: " .. describe(response)
  end
  return true
end

return plugin
