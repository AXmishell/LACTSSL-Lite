-- lactssl-plugin-files: {"i18n.json":"ddbe63f828f151b35e9320f94a31fff57410a3d3eb9907ce9005939c34bc0b10","plugin.json":"8fe0ce1fe2b3c50cb84b853683c71e3cba1e62d9578099379536ff07ec856d27"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "cloudru",
  name = "cloud.ru",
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
            key = "cloudru_service_instance_id",
            label = "Service Instance ID",
            required = true,
            type = "text",
          },
          {
            key = "cloudru_key_id",
            label = "Key ID",
            required = true,
            type = "text",
          },
          {
            key = "cloudru_secret",
            label = "",
            label_key = "meta.field.api_secret.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "cloudru",
        name = "cloud.ru",
      },
    },
  },
}

local api_url = "https://console.cloud.ru/api/clouddns/v1"
local auth_url = "https://auth.iam.cloud.ru/auth/system/openid/token"

local function trim_dot(name)
  return (string.gsub(name or "", "%.$", ""))
end

local function truncate(text)
  text = lactssl.util.trim(text or "")
  if #text > 300 then
    return string.sub(text, 1, 300) .. "..."
  end
  return text
end

local function decode(body)
  if not body or lactssl.util.trim(body) == "" then
    return nil
  end
  return lactssl.json.decode(body)
end

local function candidates(fqdn)
  local domain = trim_dot(fqdn)
  local labels = {}
  for label in string.gmatch(domain, "[^.]+") do
    labels[#labels + 1] = label
  end
  local out = {}
  if #labels >= 2 then
    for index = 1, #labels - 1 do
      if string.sub(labels[index], 1, 1) ~= "_" then
        local suffix = {}
        for position = index, #labels do
          suffix[#suffix + 1] = labels[position]
        end
        out[#out + 1] = lactssl.util.join(suffix, ".")
      end
    end
  end
  return out
end

local function get_token(ctx)
  local cfg = ctx.config or {}
  local key_id = lactssl.cfg.string(cfg, "cloudru_key_id", "")
  local secret = lactssl.cfg.string(cfg, "cloudru_secret", "")
  if key_id == "" or secret == "" then
    return nil, "cloudru key_id and secret are required"
  end
  local res, err = lactssl.http.request({
    method = "POST",
    url = auth_url,
    form = {
      grant_type = "access_key",
      client_id = key_id,
      client_secret = secret,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "cloudru authentication failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  local token = decode(res.body)
  if type(token) ~= "table" or type(token.access_token) ~= "string" or token.access_token == "" then
    return nil, "cloudru authentication response has no access_token"
  end
  if token.token_type and string.lower(tostring(token.token_type)) ~= "bearer" then
    return nil, "cloudru unexpected token type: " .. tostring(token.token_type)
  end
  return token.access_token
end

local function find_zone(ctx, token, fqdn)
  local cfg = ctx.config or {}
  local service_instance_id = lactssl.cfg.string(cfg, "cloudru_service_instance_id", "")
  if service_instance_id == "" then
    return nil, "cloudru service_instance_id is required"
  end
  local res, err = lactssl.http.request({
    method = "GET",
    url = api_url .. "/zones",
    query = { parentId = service_instance_id },
    headers = { ["Authorization"] = "Bearer " .. token },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "cloudru list zones failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  local payload = decode(res.body)
  local items = type(payload) == "table" and payload.items or nil
  if type(items) ~= "table" then
    return nil, "cloudru list zones response has no items"
  end
  for _, candidate in ipairs(candidates(fqdn)) do
    for _, zone in ipairs(items) do
      if type(zone) == "table" and type(zone.name) == "string"
        and string.lower(trim_dot(zone.name)) == string.lower(candidate) then
        return zone
      end
    end
  end
  return nil, "cloudru: could not find zone for " .. trim_dot(fqdn)
end

local function create_record(ctx, token, zone, fqdn, value)
  local res, err = lactssl.http.request({
    method = "POST",
    url = api_url .. "/zones/" .. lactssl.encoding.url_path_escape(zone.id) .. "/records",
    headers = { ["Authorization"] = "Bearer " .. token },
    json = {
      name = fqdn,
      type = "TXT",
      values = { value },
      ttl = "60",
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "cloudru create record failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  return true
end

local function delete_record(ctx, token, zone, fqdn)
  local res, err = lactssl.http.request({
    method = "DELETE",
    url = api_url .. "/zones/" .. lactssl.encoding.url_path_escape(zone.id)
      .. "/records/" .. lactssl.encoding.url_path_escape(fqdn) .. "/TXT",
    headers = { ["Authorization"] = "Bearer " .. token },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not res.ok then
    return nil, "cloudru delete record failed (HTTP " .. tostring(res.status) .. "): " .. truncate(res.body)
  end
  return true
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local token, tokenErr = get_token(ctx)
  if tokenErr then return nil, tokenErr end
  local zone, zoneErr = find_zone(ctx, token, challenge.fqdn)
  if zoneErr then return nil, zoneErr end
  return create_record(ctx, token, zone, challenge.fqdn, challenge.value)
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local challenge = lactssl.record.get(ctx)
  local token, tokenErr = get_token(ctx)
  if tokenErr then return nil, tokenErr end
  local zone, zoneErr = find_zone(ctx, token, challenge.fqdn)
  if zoneErr then return nil, zoneErr end
  return delete_record(ctx, token, zone, challenge.fqdn)
end

return plugin
