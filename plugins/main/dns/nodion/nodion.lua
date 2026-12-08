-- lactssl-plugin-files: {"i18n.json":"bb476b9c7c0132accf466dc2996003c1ea50b874150f7b5a8292d24a44af78ef","plugin.json":"33aa468b36b5250d337d5345403713c641d6416ef6af408ef56343d0d340f92a"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "nodion",
  name = "Nodion",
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
            key = "nodion_api_token",
            label = "",
            label_key = "meta.field.api_token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "nodion",
        name = "Nodion",
      },
    },
  },
}

local base_url = "https://api.nodion.com/v1"
local ttl = 120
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
  return (string.gsub(lactssl.util.trim(name or ""), "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function labels_of(name)
  local labels = {}
  for label in string.gmatch(name, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring((response and response.status) or 0) end
  return lactssl.util.truncate_utf8(text, 300)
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

local function subdomain(fqdn, zone)
  local name = lower(unfqdn(fqdn))
  local target = lower(unfqdn(zone))
  if name == target then return "" end
  local suffix = "." .. target
  if string.sub(name, -#suffix) ~= suffix then
    return nil, name .. " is not a subdomain of " .. target
  end
  return string.sub(name, 1, #name - #suffix)
end

local function token_of(ctx)
  local token = lactssl.cfg.string(ctx.config or {}, "nodion_api_token", "")
  if token == "" then return nil, "nodion API token is required" end
  return token
end

local function call(ctx, method, path, options)
  local token, tokenErr = token_of(ctx)
  if not token then return nil, tokenErr end
  options = options or {}
  options.method = method
  options.url = base_url .. path
  options.timeout_ms = 30000
  options.headers = options.headers or {}
  options.headers["Accept"] = "application/json"
  options.headers["Authorization"] = "Bearer " .. token
  if options.json ~= nil then options.headers["Content-Type"] = "application/json" end
  return lactssl.http.request(options)
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "nodion " .. action .. " returned invalid JSON"
  end
  return data
end

local function api_error(data)
  if type(data) == "table" then
    if type(data.errors) == "table" and #data.errors > 0 then
      return table.concat(data.errors, ", ")
    end
    if data.error ~= nil and tostring(data.error) ~= "" then return tostring(data.error) end
  end
  return nil
end

local function resolve_zone(ctx, token)
  local _, tokenErr = token_of(ctx)
  if tokenErr then return nil, tokenErr end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local zone = find_zone(fqdn)
  local sub, subErr = subdomain(fqdn, zone)
  if not sub then return nil, subErr end

  local response, err = call(ctx, "GET", "/dns_zones", { query = { name = zone } })
  if err then return nil, err end
  local data, decodeErr = decode(response, "list zones")
  if decodeErr then return nil, decodeErr end
  if not response.ok then
    return nil, "nodion list zones failed: " .. (api_error(data) or describe(response))
  end
  local zones = data.dns_zones
  if type(zones) ~= "table" then return nil, "nodion list zones response has no dns_zones" end
  for _, item in ipairs(zones) do
    if type(item) == "table" and lower(unfqdn(tostring(item.name or ""))) == zone then
      return { challenge = challenge, fqdn = fqdn, zone = zone, sub = sub, zone_id = tostring(item.id) }
    end
  end
  return nil, "nodion zone not found: " .. zone
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, err = resolve_zone(ctx, nil)
  if not state then return nil, err end
  local response, requestErr = call(ctx, "POST", "/dns_zones/" .. lactssl.encoding.url_path_escape(state.zone_id) .. "/records", {
    json = {
      record_type = "txt",
      name = state.sub,
      content = state.challenge.value,
      ttl = ttl,
    },
  })
  if requestErr then return nil, requestErr end
  local data, decodeErr = decode(response, "create record")
  if decodeErr then return nil, decodeErr end
  if not response.ok then
    return nil, "nodion create record failed: " .. (api_error(data) or describe(response))
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, err = resolve_zone(ctx, nil)
  if not state then return nil, err end
  local response, requestErr = call(ctx, "GET",
    "/dns_zones/" .. lactssl.encoding.url_path_escape(state.zone_id) .. "/records", {
      query = {
        name = state.sub,
        record_type = "txt",
        content = state.challenge.value,
      },
    })
  if requestErr then return nil, requestErr end
  local data, decodeErr = decode(response, "list records")
  if decodeErr then return nil, decodeErr end
  if not response.ok then
    return nil, "nodion list records failed: " .. (api_error(data) or describe(response))
  end
  local records = data.records
  if type(records) ~= "table" then return true end
  for _, record in ipairs(records) do
    if type(record) == "table" and record.id ~= nil
      and lower(unfqdn(tostring(record.name or ""))) == state.sub
      and tostring(record.content or "") == state.challenge.value then
      local deleteResponse, deleteErr = call(ctx, "DELETE",
        "/dns_zones/" .. lactssl.encoding.url_path_escape(state.zone_id)
          .. "/records/" .. lactssl.encoding.url_path_escape(tostring(record.id)))
      if deleteErr then return nil, deleteErr end
      if not deleteResponse.ok and deleteResponse.status ~= 404 then
        local details = decode(deleteResponse, "delete record")
        return nil, "nodion delete record failed: " .. (api_error(details) or describe(deleteResponse))
      end
    end
  end
  return true
end

return plugin
