-- lactssl-plugin-files: {"i18n.json":"533da7246c251fc6fab1231db63c84a18cebf442535d78133af3b4aa3c3fae8f","plugin.json":"ddc972405e78fdff8a981e1ffd139e73c70c0b3d2786d66ac1e8f979251c839a"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "njalla",
  name = "Njalla",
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
            key = "njalla_token",
            label = "",
            label_key = "meta.field.token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "njalla",
        name = "Njalla",
      },
    },
  },
}

local endpoint = "https://njal.la/api/1/"
local ttl = 300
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
  local token = lactssl.cfg.string(ctx.config or {}, "njalla_token", "")
  if token == "" then return nil, "njalla token is required" end
  return token
end

local function call(ctx, method, params)
  local token, tokenErr = token_of(ctx)
  if not token then return nil, tokenErr end
  local response, err = lactssl.http.request({
    method = "POST",
    url = endpoint,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Njalla " .. token,
    },
    json = { method = method, params = params },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local data = nil
  if response.body ~= nil and lactssl.util.trim(response.body) ~= "" then
    data = lactssl.json.decode(response.body)
  end
  if type(data) ~= "table" then
    return nil, "njalla " .. method .. " returned invalid JSON: " .. describe(response)
  end
  if data.error ~= nil then
    local message = ""
    if type(data.error) == "table" then
      message = tostring(data.error.message or data.error.code or "")
    else
      message = tostring(data.error)
    end
    return nil, "njalla " .. method .. " failed: " .. message
  end
  if not response.ok then
    return nil, "njalla " .. method .. " failed: " .. describe(response)
  end
  return data.result
end

local function resolve(ctx)
  local _, tokenErr = token_of(ctx)
  if tokenErr then return nil, tokenErr end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local zone = find_zone(fqdn)
  local sub, subErr = subdomain(fqdn, zone)
  if not sub then return nil, subErr end
  return { challenge = challenge, fqdn = fqdn, zone = zone, sub = sub }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local result, err = call(ctx, "add-record", {
    name = state.sub,
    domain = state.zone,
    content = state.challenge.value,
    ttl = ttl,
    type = "TXT",
  })
  if err then return nil, err end
  if type(result) ~= "table" or result.id == nil then
    return nil, "njalla add-record returned no record id"
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local result, err = call(ctx, "list-records", { domain = state.zone })
  if err then return nil, err end
  local records = type(result) == "table" and result.records or nil
  if type(records) ~= "table" then return true end

  local removed = false
  for _, record in ipairs(records) do
    if type(record) == "table" and record.id ~= nil
      and string.upper(tostring(record.type or "")) == "TXT"
      and tostring(record.content or "") == state.challenge.value then
      local name = lower(unfqdn(tostring(record.name or "")))
      if name == state.sub or name == state.fqdn then
        local _, removeErr = call(ctx, "remove-record", { id = record.id, domain = state.zone })
        if removeErr then return nil, removeErr end
        removed = true
      end
    end
  end
  if not removed then
    lactssl.log.debug("njalla: no matching TXT record for " .. state.fqdn)
  end
  return true
end

return plugin
