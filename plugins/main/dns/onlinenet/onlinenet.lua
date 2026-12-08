-- lactssl-plugin-files: {"i18n.json":"0a01cd485756a2fa9a03c5ed511c5bfa069e5d78d1c3ae61fa598bf42a03e1a5","plugin.json":"64244e99ef26f25ddedcc72229e18a890aa6ea4fbd994798d3b4aa70788208eb"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "onlinenet",
  name = "Online.net",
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
            key = "onlinenet_api_token",
            label = "",
            label_key = "meta.field.api_token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "onlinenet",
        name = "Online.net",
      },
    },
  },
}

local base_url = "https://api.online.net/api/v1"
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
  local token = lactssl.cfg.string(ctx.config or {}, "onlinenet_api_token", "")
  if token == "" then return nil, "Online.net API token is required" end
  return token
end

local function call(ctx, method, path, payload)
  local token, tokenErr = token_of(ctx)
  if not token then return nil, tokenErr end
  local options = {
    method = method,
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. token,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then
    options.headers["Content-Type"] = "application/json"
    options.json = payload
  end
  return lactssl.http.request(options)
end

local function zone_path(zone)
  return "/domain/" .. lactssl.encoding.url_path_escape(unfqdn(zone))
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

local function operation(state, change_type, include_data)
  local record = {
    name = state.sub,
    type = "TXT",
    ttl = ttl,
    data = state.challenge.value,
  }
  local op = {
    name = state.sub,
    type = "TXT",
    changeType = change_type,
    records = { record },
  }
  if include_data then op.data = state.challenge.value end
  return op
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local response, err = call(ctx, "PATCH", zone_path(state.zone) .. "/version/active", {
    operation(state, "ADD", false),
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "Online.net add record failed: " .. describe(response)
  end
  return true
end

local function record_matches(record, state)
  if type(record) ~= "table" then return false end
  if string.upper(tostring(record.type or "")) ~= "TXT" then return false end
  if tostring(record.data or "") ~= state.challenge.value then return false end
  local name = lower(unfqdn(tostring(record.name or "")))
  return name == state.sub or name == state.fqdn
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local state, resolveErr = resolve(ctx)
  if not state then return nil, resolveErr end
  local listResponse, listErr = call(ctx, "GET", zone_path(state.zone) .. "/zone")
  if listErr then return nil, listErr end
  if listResponse.status == 404 then return true end
  if not listResponse.ok then
    return nil, "Online.net list zone failed: " .. describe(listResponse)
  end
  local records = lactssl.json.decode(listResponse.body or "")
  if type(records) ~= "table" then return true end

  local found = false
  for _, record in ipairs(records) do
    if record_matches(record, state) then found = true end
  end
  if not found then return true end

  local response, err = call(ctx, "PATCH", zone_path(state.zone) .. "/version/active", {
    operation(state, "DELETE", true),
  })
  if err then return nil, err end
  if not response.ok and response.status ~= 404 then
    return nil, "Online.net delete record failed: " .. describe(response)
  end
  return true
end

return plugin
