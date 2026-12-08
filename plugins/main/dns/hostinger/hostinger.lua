-- lactssl-plugin-files: {"i18n.json":"b383948d498ac1f8dda1bb06689797090fe40f66cd2a92e8abcd99e5d5c99c34","plugin.json":"f2b267119f30b4de80ab18968049d0cd49f3699d422fa607e47336b1a8865b09"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "hostinger",
  name = "Hostinger",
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
            key = "hostinger_api_token",
            label = "",
            label_key = "meta.field.api_token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "hostinger",
        name = "Hostinger",
      },
    },
  },
}

local base_url = "https://developers.hostinger.com"
local ttl = 300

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

local function labels_of(name)
  local labels = {}
  for label in string.gmatch(name, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(text, 300)
end

local function doh_zone(fqdn)
  local response, err = lactssl.http.request({
    method = "GET",
    url = "https://cloudflare-dns.com/dns-query",
    query = { name = unfqdn(fqdn) .. ".", type = "SOA" },
    headers = { ["Accept"] = "application/dns-json" },
    timeout_ms = 8000,
  })
  if err or not response.ok then return nil end
  local data = lactssl.json.decode(response.body or "")
  if type(data) ~= "table" then return nil end
  for _, key in ipairs({ "Answer", "Authority" }) do
    local records = data[key]
    if type(records) == "table" then
      for _, record in ipairs(records) do
        if tonumber(record.type or 0) == 6 and record.name then
          local zone = string.lower(unfqdn(tostring(record.name)))
          if zone ~= "" then return zone end
        end
      end
    end
  end
  return nil
end

local function guessed_zone(fqdn)
  local labels = labels_of(string.lower(unfqdn(fqdn)))
  if #labels <= 2 then return table.concat(labels, ".") end
  local last_two = labels[#labels - 1] .. "." .. labels[#labels]
  if second_level[last_two] and #labels >= 3 then
    return labels[#labels - 2] .. "." .. last_two
  end
  return last_two
end

local function find_zone(fqdn)
  return doh_zone(fqdn) or guessed_zone(fqdn)
end

local function subdomain(fqdn, zone)
  local name = string.lower(unfqdn(fqdn))
  local z = string.lower(unfqdn(zone))
  if name == z then return "@" end
  local suffix = "." .. z
  if name:sub(-#suffix) == suffix then
    return name:sub(1, #name - #suffix)
  end
  return name
end

local function token(ctx)
  return lactssl.cfg.string(ctx.config or {}, "hostinger_api_token", "")
end

local function request(ctx, method, path, payload)
  local api_token = token(ctx)
  if api_token == "" then return nil, "hostinger api token is required" end
  local options = {
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. api_token,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function zone_path(zone)
  return "/api/dns/v1/zones/" .. lactssl.encoding.url_path_escape(unfqdn(zone))
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "hostinger " .. action .. " returned invalid JSON"
  end
  return data
end

local function record_sets(response, action)
  local data, err = decode(response, action)
  if not data then return nil, err end
  if type(data.zone) == "table" then return data.zone end
  if type(data.data) == "table" then return data.data end
  return data
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if token(ctx) == "" then return nil, "hostinger api token is required" end

  local challenge = lactssl.record.get(ctx)
  local zone = find_zone(challenge.fqdn)
  local sub = subdomain(challenge.fqdn, zone)

  local response, err = request(ctx, "PUT", zone_path(zone), {
    overwrite = false,
    zone = lactssl.json.array({
      {
        name = sub,
        type = "TXT",
        ttl = ttl,
        records = lactssl.json.array({ { content = challenge.value } }),
      },
    }),
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "hostinger add record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if token(ctx) == "" then return nil, "hostinger api token is required" end

  local challenge = lactssl.record.get(ctx)
  local zone = find_zone(challenge.fqdn)
  local sub = subdomain(challenge.fqdn, zone)

  local response, err = request(ctx, "GET", zone_path(zone), nil)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "hostinger list records failed: " .. describe(response)
  end

  local sets = record_sets(response, "list records")
  if not sets then return nil, "hostinger list records returned invalid data" end

  local target
  for _, record_set in ipairs(sets) do
    if type(record_set) == "table"
      and string.lower(tostring(record_set.type or "")) == "txt"
      and string.lower(unfqdn(tostring(record_set.name or ""))) == sub then
      target = record_set
      break
    end
  end
  if not target then return true end

  local remaining = {}
  for _, record in ipairs(target.records or {}) do
    local content = tostring(record.content or "")
    if content ~= challenge.value and content ~= '"' .. challenge.value .. '"' then
      remaining[#remaining + 1] = record
    end
  end

  if #remaining > 0 then
    target.records = remaining
    local updated, updateErr = request(ctx, "PUT", zone_path(zone), {
      overwrite = true,
      zone = lactssl.json.array({ target }),
    })
    if updateErr then return nil, updateErr end
    if not updated.ok then
      return nil, "hostinger update records failed: " .. describe(updated)
    end
    return true
  end

  local deleted, deleteErr = request(ctx, "DELETE", zone_path(zone), {
    filters = lactssl.json.array({ { name = sub, type = "TXT" } }),
  })
  if deleteErr then return nil, deleteErr end
  if deleted.status == 404 then return true end
  if not deleted.ok then
    local message = describe(deleted)
    local lower = string.lower(message)
    if string.find(lower, "not found", 1, true) or string.find(lower, "does not exist", 1, true) then
      return true
    end
    return nil, "hostinger delete records failed: " .. message
  end
  return true
end

return plugin
