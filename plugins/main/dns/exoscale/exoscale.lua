-- lactssl-plugin-files: {"i18n.json":"51c73d8a2ddf8ca1a95d012da36bcec66e7f85dd3863113049492157d1a0656d","plugin.json":"cb98dce2c6190d1953e876f8c4a2c7231ff59ec11da08c11aa006d2b4f32bfcf"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "exoscale",
  name = "Exoscale",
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
            key = "exoscale_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            secret = true,
            type = "password",
          },
          {
            key = "exoscale_api_secret",
            label = "",
            label_key = "meta.field.api_secret.label",
            secret = true,
            type = "password",
          },
          {
            key = "exoscale_endpoint",
            label = "Endpoint",
            type = "text",
          },
        },
        id = "exoscale",
        name = "Exoscale",
      },
    },
  },
}

local DEFAULT_ENDPOINT = "https://api-ch-gva-2.exoscale.com/v2"
local TTL = 120
local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://dns.google/resolve",
  "https://cloudflare-dns.com/dns-query",
}

local function trim(value) return lactssl.util.trim(tostring(value or "")) end
local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end
local function lower(value) return string.lower(tostring(value or "")) end

local function labels_of(domain)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function suffix_ok(zone, fqdn)
  return zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone)
end

local function soa_name(data)
  for _, key in ipairs({ "Answer", "Authority" }) do
    local records = data[key]
    if type(records) == "table" then
      for _, record in ipairs(records) do
        if tonumber(record.type) == 6 and type(record.name) == "string" then
          return strip_dot(record.name)
        end
      end
    end
  end
  return nil
end

local function lookup_soa(name)
  for _, url in ipairs(DOH_URLS) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = url,
      query = { name = name, type = "SOA" },
      headers = { ["Accept"] = "application/dns-json" },
      timeout_ms = 8000,
    })
    if not err and response.ok then
      local data = lactssl.json.decode(response.body)
      if type(data) == "table" then
        local owner = soa_name(data)
        if owner and owner ~= "" then return owner end
      end
    end
  end
  return nil
end

local function find_zone(fqdn)
  local name = strip_dot(fqdn)
  local owner = lookup_soa(name)
  if owner and suffix_ok(owner, name) then return owner end
  local labels = labels_of(name)
  for index = 2, #labels - 1 do
    local candidate = table.concat(labels, ".", index, #labels)
    owner = lookup_soa(candidate)
    if owner and suffix_ok(owner, candidate) then return owner end
  end
  if #labels >= 2 then
    return table.concat(labels, ".", #labels - 1, #labels)
  end
  return nil, "exoscale: could not determine DNS zone for " .. name
end

local function relative_name(fqdn, zone)
  local name = strip_dot(fqdn)
  if name == zone then return "" end
  if lactssl.util.has_suffix(name, "." .. zone) then
    return string.sub(name, 1, #name - #zone - 1)
  end
  return name
end

local function describe(response)
  return "HTTP " .. tostring((response and response.status) or 0) .. " " ..
    lactssl.util.truncate_utf8(trim((response and response.body) or ""), 300)
end

local function decode(response)
  local body = trim((response and response.body) or "")
  if body == "" then return nil end
  local data, err = lactssl.json.decode(body)
  if err then return nil, err end
  return data
end

local function client(ctx)
  local cfg = ctx.config or {}
  local key = lactssl.cfg.string(cfg, "exoscale_api_key", "")
  local secret = lactssl.cfg.string(cfg, "exoscale_api_secret", "")
  if key == "" or secret == "" then
    return nil, "exoscale: exoscale_api_key and exoscale_api_secret are required"
  end
  local base = lactssl.cfg.string(cfg, "exoscale_endpoint", DEFAULT_ENDPOINT)
  if base == "" then base = DEFAULT_ENDPOINT end
  base = string.gsub(base, "/+$", "")
  local base_path = string.match(base, "^https?://[^/]+(/.*)$") or ""
  base_path = string.gsub(base_path, "/+$", "")
  return { key = key, secret = secret, base = base, base_path = base_path }
end

local function request(c, method, path, payload)
  local body = nil
  if payload ~= nil then body = lactssl.json.encode(payload) end

  local expires = lactssl.time.now() + 600
  local parts = {
    method .. " " .. c.base_path .. path,
    body or "",
    "",
    "",
    tostring(expires),
  }
  local signature = lactssl.crypto.hmac_sha256_base64(c.secret, table.concat(parts, "\n"))
  local auth = "EXO2-HMAC-SHA256 credential=" .. c.key ..
    ",expires=" .. tostring(expires) .. ",signature=" .. signature

  local options = {
    method = method,
    url = c.base .. path,
    headers = { ["Accept"] = "application/json", ["Authorization"] = auth },
    timeout_ms = 60000,
  }
  if body ~= nil then
    options.body = body
    options.content_type = "application/json"
  end

  local response, err = lactssl.http.request(options)
  if err then return nil, err end
  if not response.ok then return nil, "exoscale: " .. method .. " " .. path .. " failed: " .. describe(response) end
  local data, decode_err = decode(response)
  if decode_err then return nil, "exoscale: invalid response: " .. decode_err end
  return data or {}
end

local function find_domain(c, zone)
  local data, err = request(c, "GET", "/dns-domain")
  if not data then return nil, err end
  local domains = data["dns-domains"] or {}
  for _, domain in ipairs(domains) do
    if tostring(domain["unicode-name"] or "") == zone then
      return domain
    end
  end
  return nil, "exoscale: DNS domain " .. zone .. " not found"
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local c, err = client(ctx)
  if not c then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(challenge.fqdn)
  if not zone then return nil, zone_err end
  local sub = relative_name(challenge.fqdn, zone)

  local domain, find_err = find_domain(c, zone)
  if not domain then return nil, find_err end
  local domain_id = tostring(domain.id or "")
  if domain_id == "" then return nil, "exoscale: DNS domain has no id" end

  local ok, create_err = request(c, "POST", "/dns-domain/" .. domain_id .. "/record", {
    name = sub,
    ttl = TTL,
    content = challenge.value,
    type = "TXT",
  })
  if not ok then return nil, "exoscale: create record: " .. tostring(create_err) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local c, err = client(ctx)
  if not c then return nil, err end

  local challenge = lactssl.record.get(ctx)
  local zone, zone_err = find_zone(challenge.fqdn)
  if not zone then return nil, zone_err end
  local sub = relative_name(challenge.fqdn, zone)

  local domain, find_err = find_domain(c, zone)
  if not domain then return nil, find_err end
  local domain_id = tostring(domain.id or "")
  if domain_id == "" then return nil, "exoscale: DNS domain has no id" end

  local data, list_err = request(c, "GET", "/dns-domain/" .. domain_id .. "/record")
  if not data then return nil, list_err end

  local records = data["dns-domain-records"] or {}
  local quoted = '"' .. challenge.value .. '"'
  for _, record in ipairs(records) do
    if tostring(record.name or "") == sub and lower(record.type) == "txt" then
      local content = tostring(record.content or "")
      if content == challenge.value or content == quoted then
        local record_id = tostring(record.id or "")
        if record_id ~= "" then
          local ok, del_err = request(c, "DELETE", "/dns-domain/" .. domain_id .. "/record/" .. record_id)
          if not ok then return nil, "exoscale: delete record: " .. tostring(del_err) end
          return true
        end
      end
    end
  end

  lactssl.log.debug("exoscale: no matching TXT record for " .. strip_dot(challenge.fqdn))
  return true
end

return plugin
