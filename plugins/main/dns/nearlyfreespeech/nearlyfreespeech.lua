-- lactssl-plugin-files: {"i18n.json":"718340b76b1e1b2c2a0dcbfa31c656c99b80f7ac8ee442fb2971448711fa8b61","plugin.json":"aac1867f5b66bed15ff70a198500acab4e2c03debdc528514cba458c6344c79b"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "nearlyfreespeech",
  name = "NearlyFreeSpeech.NET",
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
            key = "nearlyfreespeech_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "nearlyfreespeech_login",
            label = "Login",
            required = true,
            type = "text",
          },
        },
        id = "nearlyfreespeech",
        name = "NearlyFreeSpeech.NET",
      },
    },
  },
}

local base_url = "https://api.nearlyfreespeech.net"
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
  return (string.gsub(name or "", "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function describe(response)
  local text = lactssl.util.trim((response and response.body) or "")
  if text == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return lactssl.util.truncate_utf8(text, 300)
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
  if name == target then
    return nil, "no subdomain because the domain and the zone are identical: " .. name
  end
  local suffix = "." .. target
  if string.sub(name, -#suffix) ~= suffix then
    return nil, name .. " is not a subdomain of " .. target
  end
  return string.sub(name, 1, #name - #suffix)
end

local function credentials(ctx)
  local config = ctx.config or {}
  local apiKey = lactssl.cfg.string(config, "nearlyfreespeech_api_key", "")
  local login = lactssl.cfg.string(config, "nearlyfreespeech_login", "")
  if login == "" or apiKey == "" then
    return nil, nil, "nearlyfreespeech API credentials are missing"
  end
  return login, apiKey
end

local function check_credentials(ctx)
  local login, apiKey, credErr = credentials(ctx)
  if not login then return nil, credErr end
  return true
end

local function sign(login, apiKey, path, body)
  local timestamp = tostring(math.floor(lactssl.time.now()))
  local salt = string.sub(lactssl.crypto.random_hex(16), 1, 16)
  local uri = "/" .. string.gsub(path or "", "^/+", "")
  local bodyHash = lactssl.crypto.sha1(body)
  local input = login .. ";" .. timestamp .. ";" .. salt .. ";" .. apiKey .. ";" .. uri .. ";" .. bodyHash
  return login .. ";" .. timestamp .. ";" .. salt .. ";" .. lactssl.crypto.sha1(input)
end

local function change(ctx, zone, name, value, add)
  local login, apiKey, credErr = credentials(ctx)
  if not login then return nil, credErr end

  local form = { name = name, type = "TXT", data = value }
  if add then form.ttl = tostring(ttl) end
  local body = lactssl.encoding.form_encode(form)
  local path = "/dns/" .. unfqdn(zone) .. (add and "/addRR" or "/removeRR")

  local response, err = lactssl.http.request({
    method = "POST",
    url = base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Content-Type"] = "application/x-www-form-urlencoded",
      ["X-NFSN-Authentication"] = sign(login, apiKey, path, body),
    },
    body = body,
    timeout_ms = 30000,
  })
  if err then return nil, err end

  if response.status == 200 then return true end
  if not add and response.status == 404 then return true end
  if not response.ok then
    local text = describe(response)
    local lowerText = lower(text)
    if not add and (string.find(lowerText, "not found", 1, true)
      or string.find(lowerText, "no record", 1, true)
      or string.find(lowerText, "does not exist", 1, true)) then
      return true
    end
    return nil, "nearlyfreespeech " .. (add and "add" or "remove") .. " record failed: " .. text
  end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)
  local name, subErr = subdomain(fqdn, zone)
  if not name then return nil, "nearlyfreespeech: " .. subErr end
  return change(ctx, zone, name, challenge.value, true)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local ok, credErr = check_credentials(ctx)
  if not ok then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = find_zone(fqdn)
  local name, subErr = subdomain(fqdn, zone)
  if not name then return nil, "nearlyfreespeech: " .. subErr end
  return change(ctx, zone, name, challenge.value, false)
end

return plugin
