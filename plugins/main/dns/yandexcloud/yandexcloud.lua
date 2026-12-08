-- lactssl-plugin-files: {"i18n.json":"87ea14cdfa7607b0c59f8fea19df97be0b773dd069be951d4d8948413e93505a","plugin.json":"22d0989b3832158bb94632cd8f2f55c534887b9180697d18ec6597911b406895"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "yandexcloud",
  name = "Yandex Cloud",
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
            key = "yandex_cloud_iam_token",
            label = "Iam Token",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "yandex_cloud_folder_id",
            label = "Folder ID",
            required = true,
            type = "text",
          },
        },
        id = "yandexcloud",
        name = "Yandex Cloud",
      },
    },
  },
}

local DNS_BASE = "https://dns.api.cloud.yandex.net/dns/v1"
local IAM_TOKEN_URL = "https://iam.api.cloud.yandex.net/iam/v1/tokens"
local TTL = 60
local DOH_URLS = {
  "https://dns.alidns.com/resolve",
  "https://doh.pub/dns-query",
  "https://cloudflare-dns.com/dns-query",
}
local SECOND_LEVEL = {
  ["co.uk"] = true, ["org.uk"] = true, ["me.uk"] = true, ["ac.uk"] = true,
  ["com.au"] = true, ["net.au"] = true, ["org.au"] = true,
  ["co.jp"] = true, ["co.nz"] = true, ["co.za"] = true,
  ["com.cn"] = true, ["net.cn"] = true, ["org.cn"] = true, ["gov.cn"] = true,
  ["com.hk"] = true, ["com.tw"] = true, ["co.kr"] = true, ["com.sg"] = true,
  ["com.br"] = true, ["com.mx"] = true, ["com.tr"] = true, ["co.in"] = true,
  ["co.il"] = true, ["com.ar"] = true, ["com.pl"] = true, ["co.id"] = true,
  ["com.my"] = true, ["com.vn"] = true, ["co.th"] = true, ["com.ph"] = true,
}

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function strip_dot(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function lower(value)
  return string.lower(strip_dot(value))
end

local function describe(response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  return body
end

local function contains(list, value)
  if type(list) ~= "table" then return false end
  for _, item in ipairs(list) do
    if tostring(item) == value then return true end
  end
  return false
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
          local owner = lower(record.name)
          if owner ~= "" then return owner end
        end
      end
    end
  end
  return nil
end

local function lookup_soa(name)
  for _, endpoint in ipairs(DOH_URLS) do
    local response, err = lactssl.http.request({
      method = "GET",
      url = endpoint,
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

local function zone_is_suffix(zone, fqdn)
  return zone ~= "" and (zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone))
end

local function guessed_zone(fqdn)
  local labels = labels_of(lower(fqdn))
  if #labels <= 2 then return table.concat(labels, ".") end
  local last_two = labels[#labels - 1] .. "." .. labels[#labels]
  if SECOND_LEVEL[last_two] and #labels >= 3 then
    return labels[#labels - 2] .. "." .. last_two
  end
  return last_two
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
  local name = lower(fqdn)
  if name == zone then return "@" end
  local suffix = "." .. zone
  if string.sub(name, -#suffix) == suffix then
    return string.sub(name, 1, #name - #suffix)
  end
  return name
end

local function credentials(ctx)
  local cfg = (ctx and ctx.config) or {}
  local token = trim(lactssl.cfg.string(cfg, "yandex_cloud_iam_token", ""))
  local folder_id = trim(lactssl.cfg.string(cfg, "yandex_cloud_folder_id", ""))
  if token == "" or folder_id == "" then
    return nil, "yandexcloud: yandex_cloud_iam_token and yandex_cloud_folder_id are required"
  end
  return token, folder_id
end

-- 与 lego 一致：配置值是 base64 编码的服务账号 key JSON；也兼容直接粘贴 IAM token。
local function service_account_key(raw)
  local decoded = lactssl.encoding.base64_decode(raw)
  if not decoded then return nil end
  local key = lactssl.json.decode(decoded)
  if type(key) ~= "table" or trim(key.private_key or "") == "" or trim(key.id or "") == "" then
    return nil
  end
  return key
end

local function iam_token(ctx)
  local raw, folder_or_err = credentials(ctx)
  if not raw then return nil, folder_or_err end

  local key = service_account_key(raw)
  if not key then return raw end

  local now = math.floor(lactssl.time.now())
  local header = lactssl.encoding.base64url_encode(lactssl.json.encode({
    alg = "RS256",
    kid = key.id,
    typ = "JWT",
  }))
  local payload = lactssl.encoding.base64url_encode(lactssl.json.encode({
    iss = key.service_account_id,
    aud = IAM_TOKEN_URL,
    iat = now,
    exp = now + 3600,
  }))
  local signing_input = header .. "." .. payload

  local signature, signErr = lactssl.crypto.rsa_sha256_sign(key.private_key, signing_input)
  if not signature then
    return nil, "yandexcloud: sign JWT failed: " .. tostring(signErr)
  end
  local signature_b64 = lactssl.encoding.base64_decode(signature)
  if not signature_b64 then
    return nil, "yandexcloud: invalid JWT signature encoding"
  end

  local jwt = signing_input .. "." .. lactssl.encoding.base64url_encode(signature_b64)
  local response, err = lactssl.http.request({
    method = "POST",
    url = IAM_TOKEN_URL,
    json = { jwt = jwt },
    headers = { ["Accept"] = "application/json" },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    return nil, "yandexcloud: exchange IAM token failed: " .. describe(response)
  end
  local decoded, decodeErr = lactssl.json.decode(response.body or "")
  if decodeErr or type(decoded) ~= "table" or trim(decoded.iamToken or "") == "" then
    return nil, "yandexcloud: exchange IAM token returned invalid JSON"
  end
  return trim(decoded.iamToken)
end

local function call(ctx, method, path, options)
  options = options or {}
  local token, tokenErr = iam_token(ctx)
  if not token then return nil, tokenErr end

  local response, err = lactssl.http.request({
    method = method,
    url = DNS_BASE .. path,
    query = options.query,
    json = options.json,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. token,
    },
    timeout_ms = 30000,
  })
  return response, err
end

local function find_zone_id(ctx, auth_zone)
  local _, folder_id = credentials(ctx)
  local page_token = nil
  for _ = 1, 20 do
    local query = { folderId = folder_id, pageSize = 1000 }
    if page_token then query.pageToken = page_token end

    local response, err = call(ctx, "GET", "/zones", { query = query })
    if err then return nil, err end
    if not response.ok then
      return nil, "yandexcloud: list zones failed: " .. describe(response)
    end
    local decoded, decodeErr = lactssl.json.decode(response.body or "")
    if decodeErr or type(decoded) ~= "table" then
      return nil, "yandexcloud: list zones returned invalid JSON"
    end

    for _, zone in ipairs(decoded.zones or {}) do
      if strip_dot(zone.zone or "") == auth_zone then return tostring(zone.id) end
    end

    page_token = decoded.nextPageToken
    if page_token == nil or page_token == "" then break end
  end
  return nil, "yandexcloud: zone not found for " .. auth_zone
end

local function get_record_set(ctx, zone_id, name)
  local response, err = call(ctx, "GET", "/zones/" .. lactssl.encoding.url_path_escape(zone_id) .. ":getRecordSet", {
    query = { name = name, type = "TXT" },
  })
  if err then return nil, err end
  if response.status == 404 then return nil end
  if not response.ok then
    return nil, "yandexcloud: get record set failed: " .. describe(response)
  end
  local decoded, decodeErr = lactssl.json.decode(response.body or "")
  if decodeErr or type(decoded) ~= "table" then
    return nil, "yandexcloud: get record set returned invalid JSON"
  end
  return decoded
end

local function record_set(name, data, ttl)
  return { name = name, type = "TXT", ttl = tostring(ttl or TTL), data = data }
end

local function update_record_sets(ctx, zone_id, deletions, additions)
  local body = {}
  if #deletions > 0 then body.deletions = deletions end
  if #additions > 0 then body.additions = additions end

  local response, err = call(ctx, "POST",
    "/zones/" .. lactssl.encoding.url_path_escape(zone_id) .. ":updateRecordSets", { json = body })
  if err then return nil, err end
  if not response.ok then
    return nil, "yandexcloud: update record sets failed: " .. describe(response)
  end
  return true
end

local function context_of(ctx)
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local auth_zone = find_zone(fqdn)
  local zone_id, zoneErr = find_zone_id(ctx, auth_zone)
  if not zone_id then return nil, zoneErr end
  return {
    value = challenge.value,
    name = subdomain(fqdn, auth_zone),
    zone_id = zone_id,
  }
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local info, infoErr = context_of(ctx)
  if not info then return nil, infoErr end

  local existing, err = get_record_set(ctx, info.zone_id, info.name)
  if err then return nil, err end

  if existing and contains(existing.data, info.value) then return true end

  local data = {}
  if existing then
    for _, item in ipairs(existing.data or {}) do data[#data + 1] = tostring(item) end
  end
  data[#data + 1] = info.value

  local deletions = {}
  if existing then deletions[1] = existing end

  return update_record_sets(ctx, info.zone_id, deletions, { record_set(info.name, data, TTL) })
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local info, infoErr = context_of(ctx)
  if not info then return nil, infoErr end

  local existing, err = get_record_set(ctx, info.zone_id, info.name)
  if err then return nil, err end
  if not existing then return true end
  if not contains(existing.data, info.value) then return true end

  local remaining = {}
  for _, item in ipairs(existing.data or {}) do
    if tostring(item) ~= info.value then remaining[#remaining + 1] = tostring(item) end
  end

  local additions = {}
  if #remaining > 0 then additions[1] = record_set(info.name, remaining, existing.ttl or TTL) end

  return update_record_sets(ctx, info.zone_id, { existing }, additions)
end

return plugin
