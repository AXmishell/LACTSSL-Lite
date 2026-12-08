-- lactssl-plugin-files: {"i18n.json":"a12aa2568a3fdb38bb26487076606f52adbaa3f6919865b9ec6c25126f0b9bfd","plugin.json":"afaef558269f0d31539e849fc4097a15110778639b86b9b00c60e872590d185e"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "gcloud",
  name = "Google Cloud DNS",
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
            help_key = "meta.field.service_account.help",
            key = "service_account",
            label = "",
            label_key = "meta.field.service_account.label",
            secret = true,
            type = "textarea",
          },
          {
            help_key = "meta.field.project.help",
            key = "project",
            label = "",
            label_key = "meta.field.project.label",
            type = "text",
          },
          {
            default = "false",
            help_key = "meta.field.allow_private_zone.help",
            key = "allow_private_zone",
            label = "",
            label_key = "meta.field.allow_private_zone.label",
            options = {
              {
                label = "",
                label_key = "meta.field.boolean.false",
                value = "false",
              },
              {
                label = "",
                label_key = "meta.field.boolean.true",
                value = "true",
              },
            },
            type = "select",
          },
        },
        id = "gcloud",
        name = "Google Cloud DNS",
      },
    },
  },
}

local scope = "https://www.googleapis.com/auth/ndev.clouddns.readwrite"
local base_url = "https://dns.googleapis.com/dns/v1"
local ttl = 300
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

local function trim(value)
  return lactssl.util.trim(tostring(value or ""))
end

local function unfqdn(value)
  return (string.gsub(trim(value), "%.$", ""))
end

local function lower(value)
  return string.lower(trim(value))
end

local function unquote(value)
  local text = trim(value)
  if #text >= 2 and string.sub(text, 1, 1) == '"' and string.sub(text, -1) == '"' then
    return string.sub(text, 2, -2)
  end
  return text
end

local function quote(value)
  return '"' .. tostring(value or "") .. '"'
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
          local owner = string.lower(unfqdn(record.name))
          if owner ~= "" then return owner end
        end
      end
    end
  end
  return nil
end

local function lookup_soa(name)
  for _, url in ipairs(doh_urls) do
    local response = lactssl.http.request({
      method = "GET",
      url = url,
      query = { name = name, type = "SOA" },
      headers = { ["Accept"] = "application/dns-json" },
      timeout_ms = 8000,
    })
    if response and response.ok then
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
  local labels = labels_of(fqdn)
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

local function base64url(value)
  return lactssl.encoding.base64url_encode(value)
end

local function service_account(ctx)
  local text = trim(lactssl.cfg.string(ctx.config or {}, "service_account", ""))
  if text == "" then return nil, "gcloud service account JSON is required" end
  if string.sub(text, 1, 1) ~= "{" then
    return nil, "gcloud service_account must be the JSON content of the service account key (file paths are not supported by the Lua host)"
  end
  local data, err = lactssl.json.decode(text)
  if err or type(data) ~= "table" then
    return nil, "gcloud service account JSON is invalid"
  end
  local private_key = tostring(data.private_key or "")
  private_key = string.gsub(private_key, "\\n", "\n")
  if trim(private_key) == "" then
    return nil, "gcloud service account JSON has no private_key"
  end
  local email = trim(data.client_email or "")
  if email == "" then return nil, "gcloud service account JSON has no client_email" end
  local token_uri = trim(data.token_uri or "")
  if token_uri == "" then token_uri = "https://oauth2.googleapis.com/token" end
  local project = trim(lactssl.cfg.string(ctx.config or {}, "project", ""))
  if project == "" then project = trim(data.project_id or "") end
  if project == "" then return nil, "gcloud project is required" end
  return {
    private_key = private_key,
    email = email,
    token_uri = token_uri,
    project = project,
  }
end

local function access_token(ctx)
  local account, accountErr = service_account(ctx)
  if not account then return nil, accountErr end

  local now = lactssl.time.now()
  local header = base64url('{"alg":"RS256","typ":"JWT"}')
  local claims = base64url(lactssl.json.encode({
    iss = account.email,
    scope = scope,
    aud = account.token_uri,
    exp = now + 3600,
    iat = now,
  }))
  local signing_input = header .. "." .. claims
  local signature, signErr = lactssl.crypto.rsa_sha256_sign(account.private_key, signing_input)
  if not signature then return nil, "gcloud sign JWT failed: " .. tostring(signErr) end
  signature = string.gsub(signature, "+", "-")
  signature = string.gsub(signature, "/", "_")
  signature = string.gsub(signature, "=+$", "")
  local assertion = signing_input .. "." .. signature

  local response, err = lactssl.http.request({
    method = "POST",
    url = account.token_uri,
    form = {
      grant_type = "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion = assertion,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not response.ok then
    local body = trim(response.body or "")
    local data = lactssl.json.decode(body)
    if type(data) == "table" and data.error_description then body = tostring(data.error_description) end
    return nil, "gcloud token request failed: " .. lactssl.util.truncate_utf8(body, 300)
  end
  local data = lactssl.json.decode(response.body or "")
  local token = type(data) == "table" and trim(data.access_token) or ""
  if token == "" then return nil, "gcloud token response did not contain access_token" end
  return token, nil, account.project
end

local function api(ctx, token, method, url, payload)
  local options = {
    method = method,
    url = url,
    headers = {
      ["Accept"] = "application/json",
      ["Authorization"] = "Bearer " .. token,
    },
    timeout_ms = 30000,
  }
  if payload ~= nil then
    options.json = payload
    options.headers["Content-Type"] = "application/json"
  end
  return lactssl.http.request(options)
end

local function describe(response)
  local body = trim(response and response.body or "")
  if body == "" then return "HTTP " .. tostring(response and response.status or 0) end
  local data = lactssl.json.decode(body)
  if type(data) == "table" and type(data.error) == "table" then
    return tostring(data.error.message or data.error.code or body)
  end
  return lactssl.util.truncate_utf8(body, 300)
end

local function zone_allowed(ctx, zone)
  local visibility = string.lower(trim(zone.visibility or ""))
  if visibility == "" or visibility == "public" then return true end
  return visibility == "private" and lactssl.cfg.bool(ctx.config or {}, "allow_private_zone")
end

local function fetch_zones(ctx, token, project, dns_name)
  local out = {}
  local page_token = nil
  local pages = 0
  while pages < 50 do
    local url = base_url .. "/projects/" .. lactssl.encoding.url_path_escape(project)
      .. "/managedZones?maxResults=100"
    if dns_name and dns_name ~= "" then
      url = url .. "&dnsName=" .. lactssl.encoding.rfc3986_encode(dns_name, true)
    end
    if page_token and page_token ~= "" then
      url = url .. "&pageToken=" .. lactssl.encoding.rfc3986_encode(page_token, true)
    end
    local response, err = api(ctx, token, "GET", url, nil)
    if err then return nil, err end
    if not response.ok then
      return nil, "gcloud list managed zones failed: " .. describe(response)
    end
    local data = lactssl.json.decode(response.body or "")
    if type(data) ~= "table" then return nil, "gcloud list managed zones returned invalid JSON" end
    for _, zone in ipairs(data.managedZones or {}) do
      if type(zone) == "table" then out[#out + 1] = zone end
    end
    page_token = data.nextPageToken
    if not page_token or trim(page_token) == "" then break end
    pages = pages + 1
  end
  return out
end

local function find_managed_zone(ctx, token, project, fqdn)
  local auth_zone = find_zone(unfqdn(fqdn))
  if auth_zone == "" then return nil, "gcloud could not determine the zone for " .. fqdn end

  local best
  local function consider(zones)
    for _, zone in ipairs(zones) do
      local dns_name = lower(zone.dnsName)
      if dns_name ~= "" and zone_allowed(ctx, zone) and zone_is_suffix(unfqdn(dns_name), unfqdn(fqdn)) then
        if not best or #dns_name > #best.dns_name then
          best = { name = trim(zone.name), dns_name = dns_name }
        end
      end
    end
  end

  local zones, err = fetch_zones(ctx, token, project, auth_zone .. ".")
  if not zones then return nil, err end
  consider(zones)

  if not best then
    zones, err = fetch_zones(ctx, token, project, nil)
    if not zones then return nil, err end
    consider(zones)
  end

  if not best or best.name == "" then
    return nil, "gcloud could not find a managed zone for " .. auth_zone
  end
  return best.name
end

local function list_rrsets(ctx, token, project, zone, fqdn)
  local url = base_url .. "/projects/" .. lactssl.encoding.url_path_escape(project)
    .. "/managedZones/" .. lactssl.encoding.url_path_escape(zone)
    .. "/rrsets?name=" .. lactssl.encoding.rfc3986_encode(fqdn, true) .. "&type=TXT"
  local response, err = api(ctx, token, "GET", url, nil)
  if err then return nil, err end
  if not response.ok then
    return nil, "gcloud list record sets failed: " .. describe(response)
  end
  local data = lactssl.json.decode(response.body or "")
  if type(data) ~= "table" then return nil, "gcloud list record sets returned invalid JSON" end
  local out = {}
  for _, rrset in ipairs(data.rrsets or {}) do
    if type(rrset) == "table" and lower(rrset.name) == fqdn
      and string.upper(trim(rrset.type or "")) == "TXT" then
      out[#out + 1] = rrset
    end
  end
  return out
end

local function clean_rrset(rrset)
  local values = {}
  for _, value in ipairs(rrset.rrdatas or {}) do values[#values + 1] = tostring(value) end
  return {
    name = rrset.name,
    type = "TXT",
    ttl = tonumber(rrset.ttl or ttl) or ttl,
    rrdatas = lactssl.json.array(values),
  }
end

local function apply_change(ctx, token, project, zone, change)
  local url = base_url .. "/projects/" .. lactssl.encoding.url_path_escape(project)
    .. "/managedZones/" .. lactssl.encoding.url_path_escape(zone) .. "/changes"
  local response, err = api(ctx, token, "POST", url, change)
  if err then return nil, err end
  if response.status == 404 then return true end
  if not response.ok then
    return nil, "gcloud apply change failed: " .. describe(response)
  end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local token, tokenErr, project = access_token(ctx)
  if not token then return nil, tokenErr end

  local zone, zoneErr = find_managed_zone(ctx, token, project, fqdn)
  if not zone then return nil, zoneErr end

  local rrsets, listErr = list_rrsets(ctx, token, project, zone, fqdn)
  if not rrsets then return nil, listErr end

  local values = {}
  local record_ttl = ttl
  local deletions = {}
  for _, rrset in ipairs(rrsets) do
    record_ttl = tonumber(rrset.ttl or ttl) or ttl
    deletions[#deletions + 1] = clean_rrset(rrset)
    for _, value in ipairs(rrset.rrdatas or {}) do
      if unquote(value) == challenge.value then return true end
      values[#values + 1] = tostring(value)
    end
  end
  values[#values + 1] = quote(challenge.value)

  local change = {
    additions = lactssl.json.array({
      {
        name = fqdn,
        type = "TXT",
        ttl = record_ttl,
        rrdatas = lactssl.json.array(values),
      },
    }),
  }
  if #deletions > 0 then change.deletions = lactssl.json.array(deletions) end
  return apply_change(ctx, token, project, zone, change)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = lower(challenge.fqdn)
  local token, tokenErr, project = access_token(ctx)
  if not token then return nil, tokenErr end

  local zone, zoneErr = find_managed_zone(ctx, token, project, fqdn)
  if not zone then return nil, zoneErr end

  local rrsets, listErr = list_rrsets(ctx, token, project, zone, fqdn)
  if not rrsets then return nil, listErr end
  if #rrsets == 0 then return true end

  local remaining = {}
  local removed = false
  local deletions = {}
  local record_ttl = ttl
  for _, rrset in ipairs(rrsets) do
    record_ttl = tonumber(rrset.ttl or ttl) or ttl
    deletions[#deletions + 1] = clean_rrset(rrset)
    for _, value in ipairs(rrset.rrdatas or {}) do
      if unquote(value) == challenge.value then
        removed = true
      else
        remaining[#remaining + 1] = tostring(value)
      end
    end
  end
  if not removed then return true end

  local change = { deletions = lactssl.json.array(deletions) }
  if #remaining > 0 then
    change.additions = lactssl.json.array({
      {
        name = fqdn,
        type = "TXT",
        ttl = record_ttl,
        rrdatas = lactssl.json.array(remaining),
      },
    })
  end
  return apply_change(ctx, token, project, zone, change)
end

return plugin
