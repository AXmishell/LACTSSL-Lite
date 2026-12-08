-- lactssl-plugin-files: {"i18n.json":"f2ce739eaf67bb8fb8295024a7597987b51f6f9e2a2d04f89aa1c376868c95e5","plugin.json":"8c5e43623a357ba9144dd751dc08695a1759eb19f5231167f8f1364c9d8bf1d6"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "stackpath",
  name = "Stackpath",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "dns.provider", version = "1", methods = { "present", "cleanup" } },
  },
  permissions = { "dns:write" },
  metadata = {
    providers = {
      {
        fields = {
          {
            key = "stackpath_client_id",
            label = "Client ID",
            required = true,
            type = "text",
          },
          {
            key = "stackpath_client_secret",
            label = "Client Secret",
            required = true,
            secret = true,
            type = "password",
          },
          {
            key = "stackpath_stack_id",
            label = "Stack ID",
            required = true,
            type = "text",
          },
        },
        id = "stackpath",
        name = "Stackpath (Deprecated)",
      },
    },
  },
}

-- Stackpath 的 DNS 服务已于 2024 年停止运营，lego v5 的 NewDNSProviderConfig
-- 直接返回 "stackpath: provider has shut down"。脚本无法绕过已下线的 API，
-- 因此 present/cleanup 统一返回明确错误，避免用户误以为记录已经写入。
local MESSAGE = "stackpath: provider has shut down"

function plugin.present(ctx)
  return nil, MESSAGE
end

function plugin.cleanup(ctx)
  return nil, MESSAGE
end

return plugin
