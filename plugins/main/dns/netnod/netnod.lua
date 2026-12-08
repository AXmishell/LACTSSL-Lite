-- lactssl-plugin-files: {"i18n.json":"4b0dbc5ebf5c6f1b4f22a5e07d736c47f13b34bd6c9427cc9e2d14601e54792b","plugin.json":"2a43652753412320d60501ff90971fc49cf090ed39dcede071ddd6e48494635a"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "netnod",
  name = "Netnod",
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
            key = "netnod_token",
            label = "",
            label_key = "meta.field.token.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "netnod",
        name = "Netnod",
      },
    },
  },
}

local base_url = "https://primarydnsapi.netnod.se"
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

local function token(ctx)
  local value = lactssl.cfg.string(ctx.config or {}, "netnod_token", "")
  if value == "" then return nil, "netnod: netnod_token is required" end
  return value
end

local function update_zone(ctx, zone, fqdn, value, change_type)
  local tokenValue, err = token(ctx)
  if not tokenValue then return nil, err end

  local response, httpErr = lactssl.http.request({
    method = "PATCH",
    url = base_url .. "/api/v1/zones/" .. lactssl.encoding.url_path_escape(unfqdn(zone) .. "."),
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Token " .. tokenValue,
    },
    json = {
      rrsets = {
        {
          name = unfqdn(fqdn) .. ".",
          type = "TXT",
          ttl = ttl,
          changetype = change_type,
          records = { { content = '"' .. value .. '"' } },
        },
      },
    },
    timeout_ms = 30000,
  })
  if httpErr then return nil, httpErr end
  return response
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)

  local response, err = update_zone(ctx, zone, fqdn, challenge.value, "EXTEND")
  if not response then return nil, err end
  if not response.ok then return nil, "netnod: update zone (extend) failed: " .. describe(response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)

  local response, err = update_zone(ctx, zone, fqdn, challenge.value, "PRUNE")
  if not response then return nil, err end
  if not response.ok and response.status ~= 404 then
    return nil, "netnod: update zone (prune) failed: " .. describe(response)
  end
  return true
end

return plugin
