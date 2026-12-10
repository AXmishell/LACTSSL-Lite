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
