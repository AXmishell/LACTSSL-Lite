-- lactssl-plugin-files: {"i18n.json":"c13dbff7c20e5331f46d3869f44d5232c2832c8e62ca1a91a4280cb1815f4dc8","plugin.json":"ccde1412710278bbd69b7eb86e8e2731b3e9033ece4dd7fc01cda55834dbc2c7"}
local plugin = {}

-- OCI DNS via API-key HTTP Signature. The Lua host has no filesystem access,
-- so the private key is pasted into the optional oci_privkey field; instance
-- principal and ~/.oci/config based auth are intentionally not supported.

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "oraclecloud",
  name = "Oracle Cloud DNS",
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
            key = "oci_region",
            label = "",
            label_key = "meta.field.region.label",
            type = "text",
          },
          {
            key = "oci_user_ocid",
            label = "User Ocid",
            type = "text",
          },
          {
            key = "oci_tenancy_ocid",
            label = "Tenancy Ocid",
            type = "text",
          },
          {
            key = "oci_fingerprint",
            label = "Fingerprint",
            type = "text",
          },
          {
            key = "oci_pubkey_fingerprint",
            label = "Pubkey Fingerprint",
            secret = true,
            type = "password",
          },
          {
            key = "oci_privkey_pass",
            label = "Privkey Pass",
            secret = true,
            type = "password",
          },
          {
            key = "oci_auth_type",
            label = "Auth Type",
            type = "text",
          },
          {
            key = "oci_compartment_ocid",
            label = "Compartment Ocid",
            type = "text",
          },
          {
            key = "oci_profile",
            label = "Profile",
            type = "text",
          },
          {
            help = "PEM content of an unencrypted OCI API signing private key",
            key = "oci_privkey",
            label = "Private Key",
            secret = true,
            type = "textarea",
          },
        },
        id = "oraclecloud",
        name = "Oracle Cloud DNS",
      },
    },
  },
}

local api_path = "/20180115"
local ttl = 300

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function unfqdn(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function lower(value)
  return string.lower(trim(value))
end

local function labels_of(name)
  local labels = {}
  for label in string.gmatch(name, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

local function zone_is_suffix(zone, fqdn)
  return #labels_of(zone) >= 1 and (zone == fqdn or lactssl.util.has_suffix(fqdn, "." .. zone))
end

local function unquote(value)
  local text = trim(value)
  if #text >= 2 and string.sub(text, 1, 1) == '"' and string.sub(text, -1) == '"' then
    return string.sub(text, 2, -2)
  end
  return text
end

local function same_value(actual, expected)
  return unquote(actual) == expected
end

local function describe(response)
  local body = trim(response and response.body or "")
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  local data = lactssl.json.decode(body)
  if type(data) == "table" and (data.message or data.code) then
    return tostring(data.code or "error") .. ": " .. tostring(data.message or "")
  end
  return lactssl.util.truncate_utf8(body, 300)
end

local function credentials(ctx)
  local config = ctx.config or {}
  local region = lower(lactssl.cfg.string(config, "oci_region", ""))
  local tenancy = trim(lactssl.cfg.string(config, "oci_tenancy_ocid", ""))
  local user = trim(lactssl.cfg.string(config, "oci_user_ocid", ""))
  local fingerprint = trim(lactssl.cfg.string(config, "oci_pubkey_fingerprint", ""))
  if fingerprint == "" then fingerprint = trim(lactssl.cfg.string(config, "oci_fingerprint", "")) end
  local compartment = trim(lactssl.cfg.string(config, "oci_compartment_ocid", ""))
  local private_key = trim(lactssl.cfg.string(config, "oci_privkey", ""))
  local auth_type = lower(lactssl.cfg.string(config, "oci_auth_type", ""))

  if auth_type == "instance_principal" or auth_type == "instanceprincipal" then
    return nil, "oraclecloud only supports API-key auth in the Lua plugin; instance-principal auth requires the OCI metadata service and is not supported"
  end
  if auth_type ~= "" and auth_type ~= "api_key" and auth_type ~= "user_principal" then
    return nil, "oraclecloud unsupported auth type: " .. auth_type .. " (only API-key auth is supported)"
  end
  if region == "" then return nil, "oraclecloud oci_region is required" end
  if tenancy == "" then return nil, "oraclecloud oci_tenancy_ocid is required" end
  if user == "" then return nil, "oraclecloud oci_user_ocid is required" end
  if fingerprint == "" then return nil, "oraclecloud oci_pubkey_fingerprint or oci_fingerprint is required" end
  if compartment == "" then return nil, "oraclecloud oci_compartment_ocid is required" end
  if private_key == "" then return nil, "oraclecloud oci_privkey (PEM private key) is required" end
  if string.find(private_key, "ENCRYPTED", 1, true) then
    return nil, "oraclecloud encrypted private keys are not supported; paste an unencrypted PEM key"
  end
  if not string.find(private_key, "-----BEGIN", 1, true) then
    return nil, "oraclecloud oci_privkey is not a PEM private key"
  end

  return {
    region = region,
    tenancy = tenancy,
    user = user,
    fingerprint = fingerprint,
    compartment = compartment,
    private_key = private_key,
    host = "dns." .. region .. ".oraclecloud.com",
    key_id = tenancy .. "/" .. user .. "/" .. fingerprint,
  }
end

local function encode_query(params)
  local parts = {}
  for _, item in ipairs(params) do
    parts[#parts + 1] = item[1] .. "=" .. lactssl.encoding.rfc3986_encode(tostring(item[2] or ""), true)
  end
  return table.concat(parts, "&")
end

local function sign(auth, method, path, query, body)
  local date = lactssl.time.format_utc(lactssl.time.now(), "Mon, 02 Jan 2006 15:04:05 GMT")
  local target = string.lower(method) .. " " .. path
  if query and query ~= "" then target = target .. "?" .. query end

  local lines = {
    "date: " .. date,
    "(request-target): " .. target,
    "host: " .. auth.host,
  }
  local signed_headers = { "date", "(request-target)", "host" }
  local headers = {
    ["Date"] = date,
    ["Accept"] = "application/json",
  }

  if body and #body > 0 and (method == "POST" or method == "PUT" or method == "PATCH") then
    local body_hash = lactssl.encoding.base64_encode(lactssl.encoding.hex_decode(lactssl.crypto.sha256(body)))
    lines[#lines + 1] = "content-length: " .. tostring(#body)
    lines[#lines + 1] = "content-type: application/json"
    lines[#lines + 1] = "x-content-sha256: " .. body_hash
    signed_headers[#signed_headers + 1] = "content-length"
    signed_headers[#signed_headers + 1] = "content-type"
    signed_headers[#signed_headers + 1] = "x-content-sha256"
    headers["Content-Length"] = tostring(#body)
    headers["Content-Type"] = "application/json"
    headers["X-Content-SHA256"] = body_hash
  end

  local signature, err = lactssl.crypto.rsa_sha256_sign(auth.private_key, table.concat(lines, "\n"))
  if not signature then
    return nil, "oraclecloud sign request failed: " .. tostring(err)
  end
  headers["Authorization"] = 'Signature version="1",headers="' .. table.concat(signed_headers, " ")
    .. '",keyId="' .. auth.key_id .. '",algorithm="rsa-sha256",signature="' .. signature .. '"'
  return headers, nil
end

local function request(ctx, method, path, query, payload)
  local auth, credErr = credentials(ctx)
  if not auth then return nil, credErr end

  local body = ""
  if payload ~= nil then body = lactssl.json.encode(payload) end
  local headers, signErr = sign(auth, method, path, query, body)
  if not headers then return nil, signErr end

  local url = "https://" .. auth.host .. path
  if query and query ~= "" then url = url .. "?" .. query end
  local options = {
    method = method,
    url = url,
    headers = headers,
    timeout_ms = 30000,
  }
  if body ~= "" then
    options.body = body
    options.content_type = "application/json"
  end
  return lactssl.http.request(options)
end

local function list_zones(ctx)
  local auth, credErr = credentials(ctx)
  if not auth then return nil, credErr end

  local zones = {}
  local page
  local pages = 0
  while pages < 50 do
    local params = {
      { "compartmentId", auth.compartment },
      { "limit", "100" },
    }
    if page and page ~= "" then params[#params + 1] = { "page", page } end
    local response, err = request(ctx, "GET", api_path .. "/zones", encode_query(params), nil)
    if err then return nil, err end
    if not response.ok then
      return nil, "oraclecloud list zones failed: " .. describe(response)
    end
    local data = lactssl.json.decode(response.body or "")
    local items = data
    if type(data) == "table" and type(data.items) == "table" then items = data.items end
    if type(items) ~= "table" then return nil, "oraclecloud list zones returned invalid JSON" end
    for _, zone in ipairs(items) do
      if type(zone) == "table" then zones[#zones + 1] = zone end
    end
    page = trim((response.headers or {})["opc-next-page"])
    if page == "" then break end
    pages = pages + 1
  end
  return zones
end

local function find_zone(ctx, fqdn)
  local zones, err = list_zones(ctx)
  if not zones then return nil, err end

  local best, best_score, best_name
  for _, zone in ipairs(zones) do
    local name = lower(unfqdn(zone.name))
    local state = string.upper(trim(zone.lifecycleState or ""))
    if name ~= "" and (state == "" or state == "ACTIVE") and zone_is_suffix(name, fqdn) then
      local score = 0
      if string.upper(trim(zone.scope or "")) == "GLOBAL" then score = score + 2 end
      if string.upper(trim(zone.zoneType or "")) == "PRIMARY" then score = score + 1 end
      if not best or score > best_score or (score == best_score and #name > #best_name) then
        best = zone
        best_score = score
        best_name = name
      end
    end
  end
  if not best then
    return nil, "oraclecloud could not find a zone for " .. fqdn .. " in the configured compartment"
  end
  return trim(best.id or "") ~= "" and trim(best.id) or best_name
end

local function list_records(ctx, auth, zone_ref, domain)
  local records = {}
  local page
  local pages = 0
  local path = api_path .. "/zones/" .. lactssl.encoding.url_path_escape(zone_ref)
    .. "/records/" .. lactssl.encoding.url_path_escape(domain)
  while pages < 50 do
    local params = {
      { "compartmentId", auth.compartment },
      { "rtype", "TXT" },
    }
    if page and page ~= "" then params[#params + 1] = { "page", page } end
    local response, err = request(ctx, "GET", path, encode_query(params), nil)
    if err then return nil, err end
    if response.status == 404 then return records end
    if not response.ok then
      return nil, "oraclecloud list records failed: " .. describe(response)
    end
    local data = lactssl.json.decode(response.body or "")
    local items = data
    if type(data) == "table" and type(data.items) == "table" then items = data.items end
    if type(items) ~= "table" then return nil, "oraclecloud list records returned invalid JSON" end
    for _, record in ipairs(items) do
      if type(record) == "table" then records[#records + 1] = record end
    end
    page = trim((response.headers or {})["opc-next-page"])
    if page == "" then break end
    pages = pages + 1
  end
  return records
end

local function record_path(zone_ref, domain)
  return api_path .. "/zones/" .. lactssl.encoding.url_path_escape(zone_ref)
    .. "/records/" .. lactssl.encoding.url_path_escape(domain)
end

local function patch_records(ctx, zone_ref, domain, items, allow_missing)
  local response, err = request(ctx, "PATCH", record_path(zone_ref, domain), "", {
    items = lactssl.json.array(items),
  })
  if err then return nil, err end
  if response.status == 404 and allow_missing then return true end
  if not response.ok then
    return nil, "oraclecloud patch records failed: " .. describe(response)
  end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local auth, credErr = credentials(ctx)
  if not auth then return nil, credErr end

  local zone_ref, zoneErr = find_zone(ctx, fqdn)
  if not zone_ref then return nil, zoneErr end

  local records, listErr = list_records(ctx, auth, zone_ref, fqdn)
  if not records then return nil, listErr end
  for _, record in ipairs(records) do
    if string.upper(trim(record.rtype or "")) == "TXT" and same_value(record.rdata, challenge.value) then
      return true
    end
  end

  local ok, err = patch_records(ctx, zone_ref, fqdn, {
    {
      domain = fqdn,
      rdata = challenge.value,
      rtype = "TXT",
      ttl = ttl,
      isProtected = false,
    },
  }, false)
  if not ok then return nil, err end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(unfqdn(challenge.fqdn))
  local auth, credErr = credentials(ctx)
  if not auth then return nil, credErr end

  local zone_ref, zoneErr = find_zone(ctx, fqdn)
  if not zone_ref then return nil, zoneErr end

  local records, listErr = list_records(ctx, auth, zone_ref, fqdn)
  if not records then return nil, listErr end

  local operation
  for _, record in ipairs(records) do
    if string.upper(trim(record.rtype or "")) == "TXT" and same_value(record.rdata, challenge.value) then
      local hash = trim(record.recordHash or "")
      if hash ~= "" then
        operation = { recordHash = hash, operation = "REMOVE" }
      else
        operation = {
          domain = fqdn,
          rdata = record.rdata,
          rtype = "TXT",
          ttl = tonumber(record.ttl or ttl) or ttl,
          operation = "REMOVE",
        }
      end
      break
    end
  end
  if not operation then return true end

  local ok, err = patch_records(ctx, zone_ref, fqdn, { operation }, true)
  if not ok then return nil, err end
  return true
end

return plugin
