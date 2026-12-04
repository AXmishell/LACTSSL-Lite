local plugin = {}

plugin.manifest = {
  protocol = "v1",
  name = "Domain Offensive (do.de)",
  version = "1.0.0",
  providers = {
    {
      id = "dode",
      capabilities = { "record-write-v1" },
      name = "Domain Offensive (do.de)",
      fields = {
        { key = "dode_token", label_key = "meta.field.token.label", type = "password", required = true },
      },
    },
  },
}

local base_url = "https://my.do.de/api"

local function trim_dot(value)
  return (string.gsub(lactssl.util.trim(value or ""), "%.$", ""))
end

local function change(ctx, clear)
  local token = lactssl.cfg.string(ctx.config or {}, "dode_token", "")
  if token == "" then return nil, "dode token is required" end
  local challenge = lactssl.record.get(ctx)
  local query = {
    token = token,
    domain = trim_dot(challenge.fqdn),
  }
  if clear then
    query.action = "delete"
  else
    query.value = challenge.value
  end
  local response, err = lactssl.http.request({
    method = "GET",
    url = base_url .. "/letsencrypt",
    query = query,
    headers = { ["Accept"] = "application/json" },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if clear and response.status == 404 then return true end
  local data = lactssl.json.decode(response.body or "")
  if type(data) ~= "table" then
    return nil, "dode returned an invalid response: " .. string.sub(response.body or "", 1, 300)
  end
  if data.Success ~= true and data.success ~= true then
    return nil, "dode request failed: " .. string.sub(response.body or "", 1, 300)
  end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, true) end

return plugin
