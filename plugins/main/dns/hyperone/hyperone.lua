-- lactssl-plugin-files: {"i18n.json":"71a78c5b4cf33a1bbadf34c6c7ec681b34de63d882e9dc85dc9b9dbdee8b684e","plugin.json":"8dae401d86f2bc055844adcadef535ae9c753be965488b3ae6ba4db27e5ba14b"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "hyperone",
  name = "HyperOne",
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
            key = "hyperone_passport_location",
            label = "Passport Location",
            type = "password",
          },
          {
            key = "hyperone_location_id",
            label = "Location ID",
            type = "text",
          },
          {
            key = "hyperone_api_url",
            label = "",
            label_key = "meta.field.api_url.label",
            type = "text",
          },
        },
        id = "hyperone",
        name = "HyperOne",
      },
    },
  },
}

local default_api_url = "https://api.hyperone.com/v2"
local default_location = "pl-waw-1"
local ttl = 300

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

local function doh_zone(fqdn)
  local response, err = lactssl.http.request({
    method = "GET",
    url = "https://cloudflare-dns.com/dns-query",
    query = { name = unfqdn(fqdn) .. ".", type = "SOA" },
    headers = { ["Accept"] = "application/dns-json" },
    timeout_ms = 8000,
  })
  if err or not response.ok then return nil end
  local data = lactssl.json.decode(response.body or "")
  if type(data) ~= "table" then return nil end
  for _, key in ipairs({ "Answer", "Authority" }) do
    local records = data[key]
    if type(records) == "table" then
      for _, record in ipairs(records) do
        if tonumber(record.type or 0) == 6 and record.name then
          local zone = string.lower(unfqdn(tostring(record.name)))
          if zone ~= "" then return zone end
        end
      end
    end
  end
  return nil
end

local function guessed_zone(fqdn)
  local labels = labels_of(string.lower(unfqdn(fqdn)))
  if #labels <= 2 then return table.concat(labels, ".") end
  local last_two = labels[#labels - 1] .. "." .. labels[#labels]
  if second_level[last_two] and #labels >= 3 then
    return labels[#labels - 2] .. "." .. last_two
  end
  return last_two
end

local function find_zone_name(fqdn)
  return doh_zone(fqdn) or guessed_zone(fqdn)
end

local function strip_slashes(value)
  return (string.gsub(value or "", "/+$", ""))
end

local function load_passport(ctx)
  local config = ctx.config or {}
  local raw = lactssl.cfg.string(config, "hyperone_passport_location", "")
  if raw == "" then
    return nil, "hyperone passport is required: paste the passport JSON into Passport Location"
  end
  -- Lua 沙箱没有文件访问能力，只接受内联的 passport JSON。
  if string.sub(lactssl.util.trim(raw), 1, 1) ~= "{" then
    return nil, "hyperone cannot read passport files in the Lua sandbox: paste the passport JSON into Passport Location"
  end
  local passport, err = lactssl.json.decode(raw)
  if err or type(passport) ~= "table" then
    return nil, "hyperone passport is not valid JSON"
  end
  if not passport.issuer or passport.issuer == "" then return nil, "hyperone passport issuer is empty" end
  if not passport.certificate_id or passport.certificate_id == "" then return nil, "hyperone passport certificate id is empty" end
  if not passport.private_key or passport.private_key == "" then return nil, "hyperone passport private key is missing" end
  if not passport.subject_id or passport.subject_id == "" then return nil, "hyperone passport subject id is empty" end
  return passport
end

local function settings(ctx)
  local passport, passport_err = load_passport(ctx)
  if not passport then return nil, passport_err end

  local project_id = string.match(passport.subject_id, "iam/project/([%a%d]+)")
  if not project_id then
    return nil, "hyperone failed to extract project id from subject id: " .. tostring(passport.subject_id)
  end

  local config = ctx.config or {}
  local api_url = strip_slashes(lactssl.cfg.string(config, "hyperone_api_url", ""))

  local location = lactssl.cfg.string(config, "hyperone_location_id", "")
  if location == "" then location = default_location end

  if api_url == "" then api_url = default_api_url end

  return {
    passport = passport,
    project_id = project_id,
    api_url = api_url,
    location = location,
    base_url = api_url .. "/dns/" .. location .. "/project/" .. project_id,
  }
end

local function build_jwt(conf)
  local passport = conf.passport
  local now = lactssl.time.now()
  local header = lactssl.json.object({ alg = "RS256", typ = "JWT", kid = passport.certificate_id })
  local claims = lactssl.json.object({
    iat = now,
    exp = now + 300,
    aud = conf.api_url,
    iss = passport.issuer,
    sub = passport.subject_id,
  })
  local header_segment = lactssl.encoding.base64url_encode(lactssl.json.encode(header))
  local claim_segment = lactssl.encoding.base64url_encode(lactssl.json.encode(claims))
  local signing_input = header_segment .. "." .. claim_segment

  local signature, err = lactssl.crypto.rsa_sha256_sign(passport.private_key, signing_input)
  if not signature then return nil, "hyperone sign jwt failed: " .. tostring(err) end
  local raw = lactssl.encoding.base64_decode(signature)
  if not raw then return nil, "hyperone decode signature failed" end
  return signing_input .. "." .. lactssl.encoding.base64url_encode(raw)
end

local function request(ctx, method, path, payload)
  local conf, conf_err = settings(ctx)
  if not conf then return nil, conf_err end

  local jwt, jwt_err = build_jwt(conf)
  if not jwt then return nil, jwt_err end

  local options = {
    method = method,
    url = conf.base_url .. path,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. jwt,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then options.json = payload end
  local response, err = lactssl.http.request(options)
  if err then return nil, err end
  return response, conf
end

local function decode(response, action)
  if response.body == nil or lactssl.util.trim(response.body) == "" then return {} end
  local data, err = lactssl.json.decode(response.body)
  if err or type(data) ~= "table" then
    return nil, "hyperone " .. action .. " returned invalid JSON"
  end
  return data
end

local function resolve_zone(ctx, zone_name)
  local response, conf = request(ctx, "GET", "/zone", nil)
  if not response then return nil, conf end
  if not response.ok then
    return nil, "hyperone list zones failed: " .. describe(response)
  end
  local zones = decode(response, "list zones")
  if not zones then return nil, "hyperone list zones returned invalid data" end
  if type(zones) ~= "table" then return nil, "hyperone list zones returned no data" end
  local wanted = string.lower(unfqdn(zone_name))
  for _, zone in ipairs(zones) do
    if type(zone) == "table" and string.lower(unfqdn(tostring(zone.dnsName or zone.name or ""))) == wanted then
      return zone, conf
    end
  end
  return nil, conf, "hyperone zone not found: " .. wanted
end

local function find_recordset(ctx, conf, zone_id, fqdn)
  local response, req_err = request(ctx, "GET",
    "/zone/" .. lactssl.encoding.url_path_escape(tostring(zone_id)) .. "/recordset", nil)
  if not response then return nil, req_err end
  if not response.ok then
    return nil, "hyperone list recordsets failed: " .. describe(response)
  end
  local sets = decode(response, "list recordsets")
  if not sets then return nil, "hyperone list recordsets returned invalid data" end
  if type(sets) ~= "table" then return nil, "hyperone list recordsets returned no data" end
  for _, recordset in ipairs(sets) do
    if type(recordset) == "table"
      and string.lower(tostring(recordset.type or "")) == "txt"
      and string.lower(unfqdn(tostring(recordset.name or ""))) == string.lower(unfqdn(fqdn)) then
      return recordset
    end
  end
  return nil
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local conf, conf_err = settings(ctx)
  if not conf then return nil, conf_err end

  local challenge = lactssl.record.get(ctx)
  local zone_name = find_zone_name(challenge.fqdn)
  local zone, zone_conf, zone_err = resolve_zone(ctx, zone_name)
  if not zone then return nil, zone_err or zone_conf end

  local fqdn = unfqdn(challenge.fqdn) .. "."
  local zone_id = tostring(zone.id)
  local zone_path = "/zone/" .. lactssl.encoding.url_path_escape(zone_id)

  local recordset, recordset_err = find_recordset(ctx, conf, zone_id, fqdn)
  if recordset_err then return nil, recordset_err end

  if not recordset then
    local response, err = request(ctx, "POST", zone_path .. "/recordset", {
      type = "TXT",
      name = fqdn,
      ttl = ttl,
      record = { content = challenge.value },
    })
    if not response then return nil, err end
    if not response.ok then
      return nil, "hyperone create recordset failed: " .. describe(response)
    end
    return true
  end

  local response, err = request(ctx, "POST",
    zone_path .. "/recordset/" .. lactssl.encoding.url_path_escape(tostring(recordset.id)) .. "/record",
    { content = challenge.value })
  if not response then return nil, err end
  if not response.ok then
    return nil, "hyperone create record failed: " .. describe(response)
  end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local conf, conf_err = settings(ctx)
  if not conf then return nil, conf_err end

  local challenge = lactssl.record.get(ctx)
  local zone_name = find_zone_name(challenge.fqdn)
  local zone, zone_conf, zone_err = resolve_zone(ctx, zone_name)
  if not zone then
    if zone_err and string.find(string.lower(zone_err), "not found", 1, true) then return true end
    return nil, zone_err or zone_conf
  end

  local fqdn = unfqdn(challenge.fqdn) .. "."
  local zone_id = tostring(zone.id)
  local zone_path = "/zone/" .. lactssl.encoding.url_path_escape(zone_id)

  local recordset, recordset_err = find_recordset(ctx, conf, zone_id, fqdn)
  if recordset_err then return nil, recordset_err end
  if not recordset then return true end

  local recordset_id = tostring(recordset.id)
  local recordset_path = zone_path .. "/recordset/" .. lactssl.encoding.url_path_escape(recordset_id)

  local response, err = request(ctx, "GET", recordset_path .. "/record", nil)
  if not response then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "hyperone list records failed: " .. describe(response)
  end

  local records = decode(response, "list records")
  if not records then return nil, "hyperone list records returned invalid data" end
  if type(records) ~= "table" then records = {} end

  if #records == 1 then
    local content = tostring(records[1].content or "")
    if content ~= challenge.value and content ~= '"' .. challenge.value .. '"' then
      return nil, "hyperone record with content " .. challenge.value .. " not found: " .. fqdn
    end
    local deleted, delete_err = request(ctx, "DELETE", recordset_path, nil)
    if not deleted then return nil, delete_err end
    if deleted.status == 404 then return true end
    if not deleted.ok then
      return nil, "hyperone delete recordset failed: " .. describe(deleted)
    end
    return true
  end

  for _, record in ipairs(records) do
    local content = tostring(record.content or "")
    if content == challenge.value or content == '"' .. challenge.value .. '"' then
      local deleted, delete_err = request(ctx, "DELETE",
        recordset_path .. "/record/" .. lactssl.encoding.url_path_escape(tostring(record.id)), nil)
      if not deleted then return nil, delete_err end
      if deleted.status == 404 then return true end
      if not deleted.ok then
        return nil, "hyperone delete record failed: " .. describe(deleted)
      end
      return true
    end
  end
  return true
end

return plugin
