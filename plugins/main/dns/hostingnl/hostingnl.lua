-- lactssl-plugin-files: {"i18n.json":"2f86d8c08041ac078b86a3f3400cbaf0e5b2c12ff6ac3465ebdecade9a653682","plugin.json":"0c11e7955ae65c28b97638eeed0565e08d971549c87200327149cec394b97553"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "hostingnl",
  name = "hosting.nl",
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
            key = "hostingnl_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "hostingnl",
        name = "hosting.nl",
      },
    },
  },
}

local base_url = "https://api.hosting.nl"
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
  if name:sub(-#suffix) == suffix then return name:sub(1, #name - #suffix) end
  return name
end

local function api_key(ctx)
  return lactssl.cfg.string(ctx.config or {}, "hostingnl_api_key", "")
end

local function request(ctx, method, path, payload)
  local key = api_key(ctx)
  if key == "" then return nil, "hostingnl api key is required" end
  local options = {
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["API-TOKEN"] = key,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  return lactssl.http.request(options)
end

local function domain_path(zone)
  return "/domains/" .. lactssl.encoding.url_path_escape(unfqdn(zone)) .. "/dns"
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "hostingnl " .. action .. " returned invalid JSON"
  end
  return data
end

local function records(response, action)
  local data, err = decode(response, action)
  if not data then return nil, err end
  if type(data.data) == "table" then return data.data end
  return data
end

local function matches(record, fqdn, sub, value)
  local name = string.lower(unfqdn(tostring(record.name or "")))
  local content = tostring(record.content or "")
  if name ~= fqdn and name ~= sub then return false end
  return content == value or content == '"' .. value .. '"'
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if api_key(ctx) == "" then return nil, "hostingnl api key is required" end

  local challenge = lactssl.record.get(ctx)
  local zone = find_zone(challenge.fqdn)
  local fqdn = string.lower(unfqdn(challenge.fqdn))
  local sub = subdomain(challenge.fqdn, zone)

  local response, err = request(ctx, "POST", domain_path(zone), lactssl.json.array({
    {
      name = fqdn,
      type = "TXT",
      content = '"' .. challenge.value .. '"',
      ttl = ttl,
      prio = 0,
    },
  }))
  if err then return nil, err end
  local data = decode(response, "add record")
  if not response.ok or (type(data) == "table" and data.success == false) then
    return nil, "hostingnl add record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if api_key(ctx) == "" then return nil, "hostingnl api key is required" end

  local challenge = lactssl.record.get(ctx)
  local zone = find_zone(challenge.fqdn)
  local fqdn = string.lower(unfqdn(challenge.fqdn))
  local sub = subdomain(challenge.fqdn, zone)

  local response, err = request(ctx, "GET", domain_path(zone), nil)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "hostingnl list records failed: " .. describe(response)
  end

  local items = records(response, "list records")
  if not items then return nil, "hostingnl list records returned invalid data" end

  local ids = {}
  for _, record in ipairs(items) do
    if type(record) == "table"
      and string.lower(tostring(record.type or "")) == "txt"
      and matches(record, fqdn, sub, challenge.value) then
      ids[#ids + 1] = { id = record.id }
    end
  end
  if #ids == 0 then return true end

  local deleted, deleteErr = request(ctx, "DELETE", domain_path(zone), lactssl.json.array(ids))
  if deleteErr then return nil, deleteErr end
  if deleted.status == 404 then return true end
  local data = decode(deleted, "delete record")
  if not deleted.ok or (type(data) == "table" and data.success == false) then
    local message = describe(deleted)
    local lower = string.lower(message)
    if string.find(lower, "not found", 1, true) or string.find(lower, "does not exist", 1, true) then
      return true
    end
    return nil, "hostingnl delete record failed: " .. message
  end
  return true
end

return plugin
