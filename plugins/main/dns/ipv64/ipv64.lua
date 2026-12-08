-- lactssl-plugin-files: {"i18n.json":"0ba578dcb94802f549270ea0a600c03c7b9d63c02486d09ec6145cd84b704f03","plugin.json":"78e0159ed2dc7f69aec0433ec309c115ed286831f77eb3d865a0631ab8249ebc"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "ipv64",
  name = "IPv64",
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
            key = "ipv64_api_key",
            label = "",
            label_key = "meta.field.api_key.label.godaddy",
            required = true,
            type = "password",
          },
        },
        id = "ipv64",
        name = "IPv64",
      },
    },
  },
}

local base_url = "https://ipv64.net"

local function trim_dot(value)
  return (string.gsub(lactssl.util.trim(value or ""), "%.$", ""))
end

local function lower(value)
  return string.lower(value or "")
end

local function describe(response)
  return "HTTP " .. tostring((response and response.status) or 0) .. " "
    .. lactssl.util.truncate_utf8(((response and response.body) or ""), 400)
end

local function api_key(ctx)
  return lactssl.cfg.string(ctx.config or {}, "ipv64_api_key", "")
end

local function headers(token)
  return {
    ["Authorization"] = "Bearer " .. token,
    ["Accept"] = "application/json",
  }
end

-- Mirrors lego's splitDomain: a three-label FQDN is treated as the domain root.
local function split_domain(full)
  local labels = {}
  for label in string.gmatch(trim_dot(full), "[^.]+") do labels[#labels + 1] = label end
  if #labels < 3 then
    return nil, nil, "unsupported domain: " .. trim_dot(full)
  end
  if #labels == 3 then
    return "", table.concat(labels, "."), nil
  end
  local root = table.concat(labels, ".", #labels - 2, #labels)
  local prefix = table.concat(labels, ".", 1, #labels - 3)
  return prefix, root, nil
end

local function change(ctx, clear)
  local token = api_key(ctx)
  if token == "" then return nil, "ipv64 API key is required" end
  local challenge = lactssl.record.get(ctx)
  local prefix, root, splitErr = split_domain(challenge.fqdn)
  if splitErr then return nil, splitErr end

  local form = {
    praefix = prefix,
    type = "TXT",
    content = challenge.value,
  }
  if clear then
    form.del_record = root
  else
    form.add_record = root
  end
  local response, err = lactssl.http.request({
    method = clear and "DELETE" or "POST",
    url = base_url .. "/api",
    headers = headers(token),
    form = form,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if response.ok then return true end
  local body = response.body or ""
  local text = lower(body)
  if clear and (response.status == 404
    or string.find(text, "not found", 1, true)
    or string.find(text, "not exist", 1, true)) then
    return true
  end
  return nil, "ipv64 " .. (clear and "delete" or "add") .. " record failed: " .. describe(response)
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, true) end

return plugin
