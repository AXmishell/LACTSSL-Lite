-- lactssl-plugin-files: {"i18n.json":"50c86e6a3a82db0a128f5d6667bf5a9cc357fa57970db27e889754deb3d5254b","plugin.json":"fe5a0a9cd79c3fd079a64ca573dd2653640c4285e9444f2e6e76b7efeb927b7e"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "rcodezero",
  name = "RcodeZero Anycast network",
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
            key = "rcodezero_api_token",
            label = "",
            label_key = "meta.field.api_token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "rcodezero",
        name = "RcodeZero Anycast network",
      },
    },
  },
}

local base_url = "https://my.rcodezero.at/api"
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
  return (string.gsub(name or "", "%.$", ""))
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
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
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

local function api_token(ctx)
  return lactssl.cfg.string(ctx.config or {}, "rcodezero_api_token", "")
end

local function call(ctx, method, path, payload)
  local token = api_token(ctx)
  if token == "" then return nil, "rcodezero api token is required" end

  local request = {
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. token,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then
    request.headers["Content-Type"] = "application/json"
    request.json = payload
  end
  return lactssl.http.request(request)
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if api_token(ctx) == "" then return nil, "rcodezero api token is required" end

  local challenge = lactssl.record.get(ctx)
  local zone = find_zone(unfqdn(challenge.fqdn))

  local rrset = {
    {
      name = challenge.fqdn,
      type = "TXT",
      changetype = "update",
      records = { { content = '"' .. challenge.value .. '"', disabled = false } },
      ttl = ttl,
    },
  }

  local response, err = call(ctx, "PATCH",
    "/v1/acme/zones/" .. lactssl.encoding.url_path_escape(zone) .. "/rrsets", rrset)
  if err then return nil, err end
  if not response.ok then
    return nil, "rcodezero update record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  if api_token(ctx) == "" then return nil, "rcodezero api token is required" end

  local challenge = lactssl.record.get(ctx)
  local zone = find_zone(unfqdn(challenge.fqdn))

  local rrset = {
    {
      name = challenge.fqdn,
      type = "TXT",
      changetype = "delete",
    },
  }

  local response, err = call(ctx, "PATCH",
    "/v1/acme/zones/" .. lactssl.encoding.url_path_escape(zone) .. "/rrsets", rrset)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "rcodezero delete record failed: " .. describe(response)
  end
  return true
end

return plugin
