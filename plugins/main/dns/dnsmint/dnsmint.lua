-- lactssl-plugin-files: {"i18n.json":"1d0a5ff874f50edfd95cf130217c434e15b1731dec6ae7c35ed68feec1845697","plugin.json":"b91677367d48c8cca7bea38d043e849fcac440de1e3a17408aeb2b6e63a74098"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "dnsmint",
  name = "DNSMint",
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
            key = "dnsmint_api_key",
            label = "API key with the dns01:write scope",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "dnsmint",
        name = "DNSMint",
      },
    },
  },
}

local base_url = "https://dnsmint.com/api"

local function change(ctx, clear)
  local apiKey = lactssl.cfg.string(ctx.config or {}, "dnsmint_api_key", "")
  if apiKey == "" then return nil, "dnsmint API key is required" end
  local challenge = lactssl.record.get(ctx)
  local response, err = lactssl.http.request({
    method = "POST",
    url = base_url .. "/httpreq/" .. (clear and "cleanup" or "present"),
    headers = {
      ["Authorization"] = "Bearer " .. apiKey,
      ["Accept"] = "application/json",
      ["Content-Type"] = "application/json",
    },
    json = {
      fqdn = challenge.fqdn,
      value = challenge.value,
    },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if clear and response.status == 404 then return true end
  if not response.ok then
    return nil, "dnsmint " .. (clear and "remove" or "add") .. " record failed: "
      .. string.sub(response.body or "", 1, 300)
  end
  return true
end

function plugin.present(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, false) end
function plugin.cleanup(ctx) if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end return change(ctx, true) end

return plugin
