-- lactssl-plugin-files: {"i18n.json":"1aac736c33b8d5f24fe7d4ab0e45c203f91d8d6ac336b9845f008f4da74ff990","plugin.json":"f214bb2d0aef24040e2779786c60bd1ac0dbb8faf9250b409b8e9d93d0c12688"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "nordname",
  name = "NordName",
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
            key = "nordname_api_key",
            label = "API key",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "nordname_customer_uuid",
            label = "UUID of the customer to access.",
            type = "text",
          },
        },
        id = "nordname",
        name = "NordName",
      },
    },
  },
}

local base_url = "https://api.nordname.fi/api/v3"
local ttl = 3600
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

local function credentials_of(ctx)
  local config = ctx.config or {}
  local api_key = lactssl.cfg.string(config, "nordname_api_key", "")
  if api_key == "" then return nil, "nordname API key is required" end
  return {
    api_key = api_key,
    customer_uuid = lactssl.util.trim(lactssl.cfg.string(config, "nordname_customer_uuid", "")),
  }
end

local function call(ctx, method, path, query)
  local creds, credErr = credentials_of(ctx)
  if not creds then return nil, credErr end
  local headers = {
    ["Accept"] = "application/json",
    ["Authorization"] = "token " .. creds.api_key,
  }
  if creds.customer_uuid ~= "" then headers["X-Customer-UUID"] = creds.customer_uuid end
  local options = {
    method = method,
    url = base_url .. path,
    headers = headers,
    timeout_ms = 30000,
  }
  if query then options.query = query end
  return lactssl.http.request(options)
end

local function resolve(ctx)
  local _, credErr = credentials_of(ctx)
  if credErr then return nil, credErr end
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
  -- The NordName client converts the record payload to query parameters for
  -- POST /domain/{domain}/add_dns_record (there is no JSON request body).
  local response, err = call(ctx, "POST",
    "/domain/" .. lactssl.encoding.url_path_escape(state.zone) .. "/add_dns_record", {
      content = state.challenge.value,
      name = state.sub,
      ttl = tostring(ttl),
      type = "TXT",
    })
  if err then return nil, err end
  if not response.ok then
    return nil, "nordname add record failed: " .. describe(response)
  end
  local data = lactssl.json.decode(response.body or "")
  if type(data) ~= "table" or data.id == nil then
    return nil, "nordname add record returned no record id"
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  -- NordName exposes a zone listing endpoint even though the lego client does
  -- not use it; use it to find the opaque record ID returned by add_dns_record.
  local listResponse, listErr = call(ctx, "GET",
    "/domain/" .. lactssl.encoding.url_path_escape(state.zone) .. "/get_dns_zone")
  if listErr then return nil, listErr end
  if listResponse.status == 404 then return true end
  if not listResponse.ok then
    return nil, "nordname list records failed: " .. describe(listResponse)
  end
  local records = lactssl.json.decode(listResponse.body or "")
  if type(records) ~= "table" then return true end
  local removed = false
  for _, record in ipairs(records) do
    if type(record) == "table" and record.id ~= nil
      and string.upper(tostring(record.type or "")) == "TXT"
      and tostring(record.content or "") == state.challenge.value then
      local name = lower(unfqdn(tostring(record.name or "")))
      if name == state.sub or name == state.fqdn then
        local response, err = call(ctx, "DELETE",
          "/domain/" .. lactssl.encoding.url_path_escape(state.zone) .. "/delete_dns_record", {
            id = tostring(record.id),
          })
        if err then return nil, err end
        if not response.ok and response.status ~= 404 then
          return nil, "nordname delete record failed: " .. describe(response)
        end
        removed = true
      end
    end
  end
  if not removed then
    lactssl.log.debug("nordname: no matching TXT record for " .. state.fqdn)
  end
  return true
end

return plugin
