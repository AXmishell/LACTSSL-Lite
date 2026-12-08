-- lactssl-plugin-files: {"i18n.json":"db9feef3f59dd10b2debd44b33d177031555c27c4898063819f2cdef255cb1a2","plugin.json":"319b928eef7606b4ff664c8ee964d0c16fe6ba594c7e9a1c9ada32ba5a5f10ca"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "netcupv1",
  name = "Netcup v1",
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
            key = "netcupv1_api_key",
            label = "API key",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "netcupv1",
        name = "Netcup v1",
      },
    },
  },
}

local base_url = "https://api.netcup.com/v1"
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

local function subdomain(fqdn, zone)
  local name = lower(unfqdn(fqdn))
  local target = lower(unfqdn(zone))
  if name == target then return "@" end
  local suffix = "." .. target
  if string.sub(name, -#suffix) ~= suffix then
    return nil, name .. " is not a subdomain of " .. target
  end
  return string.sub(name, 1, #name - #suffix)
end

local function api_key(ctx)
  local key = lactssl.cfg.string(ctx.config or {}, "netcupv1_api_key", "")
  if key == "" then return nil, "netcupv1: netcupv1_api_key is required" end
  return key
end

local function request(ctx, method, path, options)
  local key, err = api_key(ctx)
  if not key then return nil, err end
  options = options or {}
  options.method = method
  options.url = base_url .. path
  options.headers = {
    ["Accept"] = "application/json",
    ["Authorization"] = "Bearer " .. key,
  }
  options.timeout_ms = options.timeout_ms or 30000
  return lactssl.http.request(options)
end

local function find_domain(ctx, domain)
  local labels = labels_of(lower(unfqdn(domain)))
  local lastErr = nil
  for index = 1, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    local response, err = request(ctx, "GET", "/domain", {
      query = { fqdn = candidate },
    })
    if err then
      lastErr = err
    elseif response.ok then
      local data = lactssl.json.decode(response.body or "")
      if type(data) == "table" and type(data.result) == "table" and #data.result > 0 then
        return data.result[1]
      end
    else
      lastErr = "netcupv1: list domains failed: " .. describe(response)
    end
  end
  return nil, lastErr or ("netcupv1: no domain found for " .. tostring(domain))
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local key, keyErr = api_key(ctx)
  if not key then return nil, keyErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local auth_zone = find_zone(fqdn)

  local domain, domainErr = find_domain(ctx, ctx.domain or "")
  if not domain then return nil, domainErr end

  local scope, subErr = subdomain(fqdn, domain.fqdn)
  if not scope then return nil, "netcupv1: " .. subErr end

  local response, err = request(ctx, "POST",
    "/domain/" .. lactssl.encoding.url_path_escape(tostring(domain.id)) .. "/acme/challenge", {
      json = { scope = scope, value = challenge.value },
    })
  if err then return nil, err end
  if not response.ok then return nil, "netcupv1: add challenge failed: " .. describe(response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local key, keyErr = api_key(ctx)
  if not key then return nil, keyErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)

  local domain, domainErr = find_domain(ctx, ctx.domain or "")
  if not domain then
    local text = lower(tostring(domainErr))
    if string.find(text, "no domain found", 1, true) then return true end
    return nil, domainErr
  end

  local scope, subErr = subdomain(fqdn, domain.fqdn)
  if not scope then
    local text = lower(tostring(subErr))
    if string.find(text, "not a subdomain", 1, true) then return true end
    return nil, "netcupv1: " .. subErr
  end

  local response, err = request(ctx, "DELETE",
    "/domain/" .. lactssl.encoding.url_path_escape(tostring(domain.id))
      .. "/acme/challenge/" .. lactssl.encoding.url_path_escape(scope)
      .. "/" .. lactssl.encoding.url_path_escape(challenge.value))
  if err then return nil, err end
  if not response.ok and response.status ~= 404 then
    return nil, "netcupv1: delete challenge failed: " .. describe(response)
  end
  return true
end

return plugin
