-- lactssl-plugin-files: {"i18n.json":"a692a09f516427252ade20b317765b862ed4d314a4f5ca63e854efc8cd17c3da","plugin.json":"29f9922dc00254de7c79592f7acbc8bcac5138024ffa1c813db61f0c279a3d9a"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "dyndnsfree",
  name = "DynDnsFree.de API",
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
            key = "dyndnsfree_username",
            label = "",
            label_key = "meta.field.username.label",
            required = true,
            type = "text",
          },
          {
            key = "dyndnsfree_password",
            label = "",
            label_key = "meta.field.password.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "dyndnsfree",
        name = "DynDnsFree.de API",
      },
    },
  },
}

local endpoint = "https://dynup.de/acme.php"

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

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local config = ctx.config or {}
  local username = lactssl.cfg.string(config, "dyndnsfree_username", "")
  local password = lactssl.cfg.string(config, "dyndnsfree_password", "")
  if username == "" or password == "" then
    return nil, "dyndnsfree username and password are required"
  end

  local challenge = lactssl.record.get(ctx)
  local fqdn = unfqdn(challenge.fqdn)
  local zone = doh_zone(fqdn) or guessed_zone(fqdn)

  local response, err = lactssl.http.request({
    method = "GET",
    url = endpoint,
    query = {
      username = username,
      password = password,
      hostname = zone,
      add_hostname = fqdn,
      txt = challenge.value,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end

  local body = lactssl.util.trim(response.body or "")
  if not response.ok or body ~= "success" then
    return nil, "dyndnsfree add record failed: " .. (body ~= "" and body or ("HTTP " .. tostring(response.status)))
  end
  return true
end

-- 该 API 写入的 TXT 记录会自动过期删除，无需显式清理。
function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  return true
end

return plugin
