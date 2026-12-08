-- lactssl-plugin-files: {"i18n.json":"5523b6dd4f35195f7c3c9e77527616201f0d82505a6f7e9c5ddf1036cdb02a34","plugin.json":"6f77ee6435b76e83e56a122d68fadde6bdc41c628f255833635a923b376b07c9"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "vercel",
  name = "Vercel",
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
            key = "api_token",
            label = "",
            label_key = "meta.field.api_token.label",
            required = true,
            secret = true,
            type = "password",
          },
          {
            help_key = "meta.field.team_id.help",
            key = "team_id",
            label = "",
            label_key = "meta.field.team_id.label",
            type = "text",
          },
        },
        id = "vercel",
        name = "Vercel",
      },
    },
  },
}

local BASE_URL = "https://api.vercel.com"
local TTL = 60
local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://cloudflare-dns.com/dns-query",
}
local SECOND_LEVEL = {
  ["co.uk"] = true, ["org.uk"] = true, ["me.uk"] = true,
  ["com.au"] = true, ["net.au"] = true, ["org.au"] = true,
  ["co.jp"] = true, ["co.nz"] = true, ["co.za"] = true,
  ["com.cn"] = true, ["net.cn"] = true, ["org.cn"] = true,
  ["com.hk"] = true, ["com.tw"] = true, ["co.kr"] = true,
  ["com.sg"] = true, ["com.br"] = true, ["com.mx"] = true,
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

local function decode(response, action)
  if response == nil or response.body == nil or trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "vercel " .. action .. " returned invalid JSON"
  end
  return data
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

local function api_token(ctx)
  local token = trim(lactssl.cfg.string((ctx and ctx.config) or {}, "api_token", ""))
  if token == "" then return nil, "vercel missing credentials: api token" end
  return token
end

local function call(ctx, method, path, extra_query, payload)
  local token, err = api_token(ctx)
  if not token then return nil, err end

  local query = nil
  local team_id = trim(lactssl.cfg.string((ctx and ctx.config) or {}, "team_id", ""))
  if team_id ~= "" then
    query = { teamId = team_id }
    if extra_query then
      for key, value in pairs(extra_query) do query[key] = value end
    end
  else
    query = extra_query
  end

  local options = {
    method = method,
    url = BASE_URL .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. token,
    },
    timeout_ms = 30000,
  }
  if query ~= nil then options.query = query end
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function records_path(zone)
  return "/v2/domains/" .. lactssl.encoding.url_path_escape(zone) .. "/records"
end

local function list_records(ctx, zone)
  local response, err = call(ctx, "GET", records_path(zone), { limit = "100" }, nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "vercel list records failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "list records")
  if not data then return nil, decodeErr end
  if type(data.records) ~= "table" then return {} end
  return data.records
end

local function record_matches(record, fqdn, value, zone)
  if type(record) ~= "table" then return false end
  if string.upper(tostring(record.type or "")) ~= "TXT" then return false end
  local name = lower(record.name or "")
  local subdomain = fqdn
  local suffix = "." .. zone
  if lactssl.util.has_suffix(fqdn, suffix) then
    subdomain = string.sub(fqdn, 1, #fqdn - #suffix)
  end
  if name ~= fqdn and name ~= subdomain then return false end
  return tostring(record.value or "") == value
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)

  -- 重复 present 时避免写入相同 TXT。
  local records = list_records(ctx, zone)
  if records then
    for _, record in ipairs(records) do
      if record_matches(record, fqdn, challenge.value, zone) then return true end
    end
  end

  local response, err = call(ctx, "POST", records_path(zone), nil, {
    name = fqdn .. ".",
    type = "TXT",
    value = challenge.value,
    ttl = TTL,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "vercel create record failed: " .. describe(response)
  end
  local data, decodeErr = decode(response, "create record")
  if not data then return nil, decodeErr end
  if data.error ~= nil then
    return nil, "vercel create record failed: " .. lactssl.util.truncate_utf8(tostring(data.error), 300)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local zone = find_zone(fqdn)

  local records, listErr = list_records(ctx, zone)
  if not records then
    if string.find(listErr or "", "HTTP 404", 1, true) then return true end
    return nil, listErr
  end

  for _, record in ipairs(records) do
    if record_matches(record, fqdn, challenge.value, zone) and record.id ~= nil then
      local response, err = call(ctx, "DELETE",
        records_path(zone) .. "/" .. lactssl.encoding.url_path_escape(tostring(record.id)), nil, nil)
      if err then return nil, err end
      if response.status ~= 404 and not response.ok then
        return nil, "vercel delete record failed: " .. describe(response)
      end
    end
  end
  return true
end

return plugin
