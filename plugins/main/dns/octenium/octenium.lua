-- lactssl-plugin-files: {"i18n.json":"3b30d290f1c686675c0428df3cdd31ae818f8c4f929b3544d0dc646fec5508df","plugin.json":"0ded3c1774855ac6d899add1ed9c9cc09b33a5f939bd9e28d4b6c0e216418bfc"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "octenium",
  name = "Octenium",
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
            key = "octenium_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "octenium",
        name = "Octenium",
      },
    },
  },
}

local base_url = "https://api.panel.octenium.com"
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

local function api_key_of(ctx)
  local key = lactssl.cfg.string(ctx.config or {}, "octenium_api_key", "")
  if key == "" then return nil, "octenium API key is required" end
  return key
end

local function call(ctx, method, path, options)
  local key, keyErr = api_key_of(ctx)
  if not key then return nil, keyErr end
  options = options or {}
  options.method = method
  options.url = base_url .. path
  options.timeout_ms = 30000
  options.headers = options.headers or {}
  options.headers["Accept"] = "application/json"
  options.headers["X-Api-Key"] = key
  return lactssl.http.request(options)
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then
    return nil, "octenium " .. action .. " returned an empty response"
  end
  local outer = lactssl.json.decode(response.body)
  if type(outer) ~= "table" then
    return nil, "octenium " .. action .. " returned invalid JSON"
  end
  if outer["api-status"] ~= "success" then
    return nil, "octenium " .. action .. " failed: "
      .. tostring(outer["api-error"] or outer["api-status"] or describe(response))
  end
  local payload = outer["api-response"]
  if type(payload) ~= "table" then return {} end
  return payload
end

local function find_domain(ctx, zone)
  local response, err = call(ctx, "GET", "/domains", { query = { ["domain-name"] = zone } })
  if err then return nil, err end
  local data, decodeErr = decode(response, "list domains")
  if not data then return nil, decodeErr end
  if not response.ok then
    return nil, "octenium list domains failed: " .. describe(response)
  end
  local domains = data.domains
  if type(domains) ~= "table" then return nil, "octenium list domains response has no domains" end
  for id, domain in pairs(domains) do
    if type(domain) == "table"
      and lower(unfqdn(tostring(domain["domain-name"] or ""))) == lower(unfqdn(zone)) then
      return { id = tostring(id), name = zone }
    end
  end
  return nil, "octenium domain not found: " .. zone
end

local function resolve(ctx)
  local _, keyErr = api_key_of(ctx)
  if keyErr then return nil, keyErr end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local zone = find_zone(fqdn)
  local domain, domainErr = find_domain(ctx, zone)
  if not domain then return nil, domainErr end
  return { challenge = challenge, fqdn = fqdn, zone = zone, domain = domain }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local response, err = call(ctx, "POST", "/domains/dns-records/add", {
    form = {
      ["order-id"] = state.domain.id,
      ["type"] = "TXT",
      ["name"] = state.fqdn .. ".",
      ["ttl"] = tostring(ttl),
      ["value"] = state.challenge.value,
    },
  })
  if err then return nil, err end
  local _, decodeErr = decode(response, "add record")
  if decodeErr then return nil, decodeErr end
  if not response.ok then
    return nil, "octenium add record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local listResponse, listErr = call(ctx, "POST", "/domains/dns-records/list", {
    form = {
      ["order-id"] = state.domain.id,
      ["types[]"] = "TXT",
    },
  })
  if listErr then return nil, listErr end
  local data, decodeErr = decode(listResponse, "list records")
  if not data then return nil, decodeErr end
  if not listResponse.ok then
    return nil, "octenium list records failed: " .. describe(listResponse)
  end
  local records = data.records
  if type(records) ~= "table" then return true end
  for _, record in ipairs(records) do
    if type(record) == "table"
      and string.upper(tostring(record.type or "")) == "TXT"
      and lower(unfqdn(tostring(record.name or ""))) == state.fqdn
      and tostring(record.value or "") == state.challenge.value then
      local deleteResponse, deleteErr = call(ctx, "POST", "/domains/dns-records/delete", {
        form = {
          ["order-id"] = state.domain.id,
          ["line"] = tostring(record.line or record.id or ""),
        },
      })
      if deleteErr then return nil, deleteErr end
      if not deleteResponse.ok and deleteResponse.status ~= 404 then
        return nil, "octenium delete record failed: " .. describe(deleteResponse)
      end
      if deleteResponse.ok then
        local _, deleteDecodeErr = decode(deleteResponse, "delete record")
        if deleteDecodeErr then return nil, deleteDecodeErr end
      end
    end
  end
  return true
end

return plugin
