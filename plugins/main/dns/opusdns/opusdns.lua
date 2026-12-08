-- lactssl-plugin-files: {"i18n.json":"648985945f7480ff5601b54a2496657dc04393cf8e6620cc71e0f058e99a2cbb","plugin.json":"fb6500dfa9574ccf4359603b85bf65670c53c637cc7a2a20316b8d3be92efaa4"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "opusdns",
  name = "OpusDNS",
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
            key = "opusdns_api_key",
            label = "API key (format: opk_...)",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "opusdns",
        name = "OpusDNS",
      },
    },
  },
}

local base_url = "https://api.opusdns.com"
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

local function api_key_of(ctx)
  local key = lactssl.cfg.string(ctx.config or {}, "opusdns_api_key", "")
  if key == "" then return nil, "OpusDNS API key is required" end
  return key
end

local function patch(ctx, zone, operation, record)
  local key, keyErr = api_key_of(ctx)
  if not key then return nil, keyErr end
  return lactssl.http.request({
    method = "PATCH",
    url = base_url .. "/v1/dns/" .. lactssl.encoding.url_path_escape(zone) .. "/records",
    headers = {
      ["Accept"] = "application/json",
      ["Content-Type"] = "application/json",
      ["X-Api-Key"] = key,
    },
    json = {
      ops = {
        { op = operation, record = record },
      },
    },
    timeout_ms = 30000,
  })
end

local function error_message(response)
  if response.body ~= nil and lactssl.util.trim(response.body) ~= "" then
    local data = lactssl.json.decode(response.body)
    if type(data) == "table" then
      local message = tostring(data.title or "")
      if data.detail ~= nil and tostring(data.detail) ~= "" then
        message = message .. ": " .. tostring(data.detail)
      end
      if lactssl.util.trim(message) ~= "" then return message end
    end
  end
  return describe(response)
end

local function resolve(ctx)
  local _, keyErr = api_key_of(ctx)
  if keyErr then return nil, keyErr end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local zone = find_zone(fqdn)
  local sub, subErr = subdomain(fqdn, zone)
  if not sub then return nil, subErr end
  return { challenge = challenge, fqdn = fqdn, zone = zone, sub = sub }
end

local function record_of(state)
  return {
    name = state.sub,
    type = "TXT",
    ttl = ttl,
    rdata = state.challenge.value,
  }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local response, err = patch(ctx, state.zone, "upsert", record_of(state))
  if err then return nil, err end
  if not response.ok then
    return nil, "opusdns upsert record failed: " .. error_message(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local response, err = patch(ctx, state.zone, "remove", record_of(state))
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    local message = error_message(response)
    if string.find(lower(message), "not found", 1, true) then return true end
    return nil, "opusdns remove record failed: " .. message
  end
  return true
end

return plugin
