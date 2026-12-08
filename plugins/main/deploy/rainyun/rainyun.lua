-- lactssl-plugin-files: {"i18n.json":"7ff749e647a8fadca4315254c58d299988a85bc74dd2854673c508532235c71a","plugin.json":"6211aaa98fdd1f58c9e132607e5e7db7ddd855d9c1a91ba8fb2452354d472636"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "deploy",
  id = "rainyun",
  name = "RainYun",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "deployer", version = "1", methods = { "deploy" } },
  },
  permissions = { "network:http", "network:https", "network:private" },
  metadata = {
    deployers = {
      {
        deploy_fields = {
          {
            help_key = "meta.field.rainyun_cert_id.help",
            key = "cert_id",
            label = "",
            label_key = "meta.field.rainyun_cert_id.label",
            required = true,
            type = "text",
          },
        },
        fields = {
          {
            key = "api_key",
            label = "",
            label_key = "meta.field.api_key.label",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "rainyun",
        name = "RainYun",
      },
    },
  },
}

local function merge(auth, config)
  local out = {}
  for key, value in pairs(auth or {}) do out[key] = value end
  for key, value in pairs(config or {}) do out[key] = value end
  return out
end

function plugin.deploy(ctx)
  local cfg = merge(ctx.auth, ctx.config)
  local apiKey = lactssl.cfg.string(cfg, "api_key", "")
  local certID = lactssl.cfg.string(cfg, "cert_id", "")
  if apiKey == "" then return nil, "rainyun api_key is required" end
  if certID == "" then return nil, "rainyun cert_id is required" end
  local cert = ctx.certificate or {}
  local endpoint = "https://api.v2.rainyun.com/product/sslcenter/" .. lactssl.encoding.url_path_escape(certID)
  local response, err = lactssl.http.request({
    method = "PUT",
    url = endpoint,
    headers = { ["X-Api-Key"] = apiKey },
    json = { cert = cert.fullchain_pem or "", key = cert.key_pem or "" },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  local result = lactssl.json.decode(response.body)
  if type(result) ~= "table" then
    return nil, "rainyun returned invalid JSON"
  end
  local code = result.code
  if not response.ok or code == nil or (code ~= 0 and code ~= 200) then
    if result.message and result.message ~= "" then
      return nil, "rainyun error " .. tostring(code) .. ": " .. tostring(result.message)
    end
    return nil, "rainyun returned HTTP " .. tostring(response.status) .. ": " .. tostring(response.body)
  end
  return true
end

return plugin
