-- lactssl-plugin-files: {"i18n.json":"86691c5250870d945b712fedb1c5a9295701c8a85b619187462b019e9547caaf","plugin.json":"c8989285cf41ba67188d9522620ad87809901539feda6077421dedb3eaf52e08"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "yandex",
  name = "Yandex PDD",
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
            key = "yandex_pdd_token",
            label = "Yandex Pdd Token",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "yandex",
        name = "Yandex PDD",
      },
    },
  },
}

local BASE_URL = "https://pddimp.yandex.ru/api2/admin/dns"
local TTL = 21600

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

local function labels_of(name)
  local labels = {}
  for label in string.gmatch(name, "[^.]+") do labels[#labels + 1] = label end
  return labels
end

-- 与 lego yandex.splitDomain 一致：取最后两个标签作为根域，其余为子域。
local function split_domain(fqdn)
  local labels = labels_of(lower(fqdn))
  if #labels < 2 then return nil, nil, "unsupported domain: " .. fqdn end
  if #labels == 2 then return table.concat(labels, "."), "" end
  local root = labels[#labels - 1] .. "." .. labels[#labels]
  local sub = table.concat(labels, ".", 1, #labels - 2)
  return root, sub
end

local function credentials(ctx)
  local token = trim(lactssl.cfg.string((ctx and ctx.config) or {}, "yandex_pdd_token", ""))
  if token == "" then return nil, "yandex: yandex_pdd_token is required" end
  return token
end

local function call(ctx, method, suffix, data)
  local token, tokenErr = credentials(ctx)
  if not token then return nil, tokenErr end

  local options = {
    method = method,
    url = BASE_URL .. "/" .. suffix,
    headers = {
      ["Accept"] = "application/json",
      ["PddToken"] = token,
    },
    timeout_ms = 30000,
  }
  if method == "GET" then
    options.query = data
  else
    options.form = data
  end

  local response, err = lactssl.http.request(options)
  if err then return nil, err end
  if not response.ok then
    return nil, "yandex: " .. suffix .. " failed: " .. describe(response)
  end

  local decoded, decodeErr = lactssl.json.decode(response.body or "")
  if decodeErr or type(decoded) ~= "table" then
    return nil, "yandex: " .. suffix .. " returned invalid JSON"
  end
  if tostring(decoded.success or "") ~= "ok" then
    return nil, "yandex: " .. suffix .. " failed: "
      .. tostring(decoded.success or "") .. " " .. tostring(decoded.error or "")
  end
  return decoded
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local root, sub, splitErr = split_domain(challenge.fqdn)
  if not root then return nil, "yandex: " .. splitErr end

  local form = {
    domain = root,
    type = "TXT",
    ttl = TTL,
    content = challenge.value,
  }
  if sub ~= "" then form.subdomain = sub end

  local _, err = call(ctx, "POST", "add", form)
  if err then return nil, err end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local cred, credErr = credentials(ctx)
  if not cred then return nil, credErr end

  local challenge = lactssl.record.get(ctx)
  local root, sub, splitErr = split_domain(challenge.fqdn)
  if not root then return nil, "yandex: " .. splitErr end

  local listed, err = call(ctx, "GET", "list", { domain = root })
  if err then return nil, err end
  local records = listed.records
  if type(records) ~= "table" then return true end

  for _, record in ipairs(records) do
    if string.upper(tostring(record.type or "")) == "TXT"
      and tostring(record.subdomain or "") == sub
      and tostring(record.content or "") == challenge.value
      and record.record_id ~= nil then
      local _, delErr = call(ctx, "POST", "del", {
        domain = root,
        record_id = record.record_id,
      })
      if delErr then return nil, delErr end
    end
  end
  return true
end

return plugin
