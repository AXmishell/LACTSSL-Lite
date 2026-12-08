-- lactssl-plugin-files: {"i18n.json":"70fa48c634a67836b8fde33211bddd74d680310ee6ac84c2fec4b6ad40709ba9","plugin.json":"f82f3ca0a6c304229c2cd72eb67872ef6abfb26a9b48e7ea2f364df44eb52efe"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "nifcloud",
  name = "NIFCloud",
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
            key = "nifcloud_access_key_id",
            label = "",
            label_key = "meta.field.access_key_id.label",
            type = "text",
          },
          {
            key = "nifcloud_secret_access_key",
            label = "",
            label_key = "meta.field.secret_access_key.label",
            secret = true,
            type = "password",
          },
          {
            key = "nifcloud_dns_endpoint",
            label = "DNS Endpoint",
            type = "text",
          },
        },
        id = "nifcloud",
        name = "NIFCloud",
      },
    },
  },
}

local default_base_url = "https://dns.api.nifcloud.com"
local api_version = "2012-12-12N2013-12-16"
local xml_ns = "https://route53.amazonaws.com/doc/2012-12-12/"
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

local function xml_escape(text)
  text = string.gsub(text or "", "&", "&amp;")
  text = string.gsub(text, "<", "&lt;")
  text = string.gsub(text, ">", "&gt;")
  text = string.gsub(text, '"', "&quot;")
  return text
end

local function credentials(ctx)
  local cfg = ctx.config or {}
  local access = lactssl.cfg.string(cfg, "nifcloud_access_key_id", "")
  local secret = lactssl.cfg.string(cfg, "nifcloud_secret_access_key", "")
  if access == "" or secret == "" then
    return nil, "nifcloud: nifcloud_access_key_id and nifcloud_secret_access_key are required"
  end
  local endpoint = lactssl.cfg.string(cfg, "nifcloud_dns_endpoint", "")
  if endpoint == "" then endpoint = default_base_url end
  return {
    access = access,
    secret = secret,
    endpoint = string.gsub(endpoint, "/+$", ""),
  }
end

local function request(ctx, method, path, body)
  local creds, err = credentials(ctx)
  if not creds then return nil, err end

  local date = lactssl.time.format_utc(lactssl.time.now(), "Mon, 02 Jan 2006 15:04:05 GMT")
  local signature = lactssl.crypto.hmac_sha1_base64(creds.secret, date)
  local authorization = "NIFTY3-HTTPS NiftyAccessKeyId=" .. creds.access
    .. ",Algorithm=HmacSHA1,Signature=" .. signature

  local options = {
    method = method,
    url = creds.endpoint .. path,
    headers = {
      ["Date"] = date,
      ["X-Nifty-Authorization"] = authorization,
    },
    timeout_ms = 30000,
  }
  if body ~= nil then
    options.body = body
    options.content_type = "text/xml; charset=utf-8"
  end
  return lactssl.http.request(options)
end

local function change_body(action, fqdn, value)
  return '<?xml version="1.0" encoding="UTF-8"?>'
    .. '<ChangeResourceRecordSetsRequest xmlns="' .. xml_ns .. '">'
    .. "<ChangeBatch><Changes><Change>"
    .. "<Action>" .. action .. "</Action>"
    .. "<ResourceRecordSet>"
    .. "<Name>" .. xml_escape(fqdn) .. "</Name>"
    .. "<Type>TXT</Type>"
    .. "<TTL>" .. tostring(ttl) .. "</TTL>"
    .. "<ResourceRecords><ResourceRecord>"
    .. "<Value>" .. xml_escape(value) .. "</Value>"
    .. "</ResourceRecord></ResourceRecords>"
    .. "</ResourceRecordSet>"
    .. "</Change></Changes><Comment>Managed by LACTSSL-Lite</Comment></ChangeBatch>"
    .. "</ChangeResourceRecordSetsRequest>"
end

local function check_change(ctx, status_id)
  if status_id == nil or tostring(status_id) == "" then
    lactssl.log.debug("nifcloud: change response had no status id")
    return true
  end
  local response, err = request(ctx, "GET",
    "/" .. api_version .. "/change/" .. lactssl.encoding.url_path_escape(tostring(status_id)))
  if err then
    lactssl.log.warn("nifcloud: get change failed: " .. tostring(err))
    return true
  end
  if not response.ok then
    lactssl.log.warn("nifcloud: get change failed: " .. describe(response))
    return true
  end
  local status = string.match(response.body or "", "<Status>([^<]*)</Status>")
  if status ~= "INSYNC" then
    lactssl.log.debug("nifcloud: change status is " .. tostring(status))
  end
  return true
end

local function change_record(ctx, action, fqdn, value)
  local zone = find_zone(fqdn)
  local name = fqdn
  local zoneName = unfqdn(zone)
  if lower(fqdn) == lower(zoneName) then name = "@" end

  local response, err = request(ctx, "POST",
    "/" .. api_version .. "/hostedzone/" .. lactssl.encoding.url_path_escape(zoneName) .. "/rrset",
    change_body(action, name, value))
  if err then return nil, err end
  if not response.ok then
    if action == "DELETE" then
      local body = lower(tostring(response.body or ""))
      if response.status == 404
        or string.find(body, "not found", 1, true)
        or string.find(body, "invalidchangebatch", 1, true) then
        return true
      end
    end
    return nil, "nifcloud: " .. action .. " record failed: " .. describe(response)
  end

  local statusID = string.match(response.body or "", "<Id>([^<]*)</Id>")
  return check_change(ctx, statusID)
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local ok, err = change_record(ctx, "CREATE", fqdn, challenge.value)
  if not ok then return nil, err end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local ok, err = change_record(ctx, "DELETE", fqdn, challenge.value)
  if not ok then return nil, err end
  return true
end

return plugin
