-- lactssl-plugin-files: {"i18n.json":"98bd3f83212073a9d94c75c21bf79a9f1abe13154e16c764e946b7e7263e298c","plugin.json":"cef14b122aaa8f9c2140c39d4df93b9580afd5fe1cc5817f762f2cd50a571359"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "acmedns",
  name = "ACME DNS",
  version = "1.0.0",
  runtime = "lua",
  interfaces = {
    { name = "dns.provider", version = "1", methods = { "present", "cleanup" } },
  },
  permissions = { "dns:write", "network:http", "network:https", "network:private" },
  metadata = {
    providers = {
      {
        fields = {
          {
            key = "acme_dns_api_base",
            label = "API Base",
            type = "text",
          },
          {
            key = "acme_dns_storage_path",
            label = "Storage Path",
            type = "text",
          },
          {
            key = "acme_dns_storage_base_url",
            label = "Storage Base URL",
            type = "text",
          },
          {
            key = "acme_dns_allowlist",
            label = "Allowlist",
            type = "text",
          },
        },
        id = "acmedns",
        name = "ACME DNS",
      },
    },
  },
}

local function join_url(base, path)
  if string.sub(base, -1) == "/" then return base .. path end
  return base .. "/" .. path
end

local function decode(body)
  return lactssl.json.decode(body)
end

local function describe(res)
  if not res then return "no response" end
  return "HTTP " .. tostring(res.status) .. ": " .. tostring(res.body)
end

-- acme-dns stores one account per domain. The Lua runtime has no file access,
-- so only an HTTP storage backend is supported; storage_path is reported as
-- unsupported instead of silently losing the account.
local function credentials(ctx)
  local cfg = ctx.config or {}
  local api_base = lactssl.cfg.string(cfg, "acme_dns_api_base", "")
  if api_base == "" then return nil, "acmedns: acme_dns_api_base is required" end
  local storage_base = lactssl.cfg.string(cfg, "acme_dns_storage_base_url", "")
  if storage_base == "" then
    if lactssl.cfg.string(cfg, "acme_dns_storage_path", "") ~= "" then
      return nil, "acmedns: acme_dns_storage_path is not supported by the Lua plugin; configure acme_dns_storage_base_url instead"
    end
    return nil, "acmedns: acme_dns_storage_base_url is required"
  end
  return api_base, nil, storage_base
end

local function fetch_account(storage_base, domain)
  local res, err = lactssl.http.request({
    method = "GET",
    url = join_url(storage_base, domain),
    headers = { ["Accept"] = "application/json" },
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if res.status == 404 then return nil end
  if not res.ok then return nil, "acmedns: storage lookup failed: " .. describe(res) end
  local account, decodeErr = decode(res.body)
  if decodeErr then return nil, decodeErr end
  if type(account) ~= "table" then return nil, "acmedns: invalid storage response" end
  return account
end

local function register_account(ctx, api_base, storage_base, challenge)
  local cfg = ctx.config or {}
  local allowlist = lactssl.cfg.list(cfg, "acme_dns_allowlist")
  local payload
  if #allowlist > 0 then payload = { allowfrom = lactssl.json.array(allowlist) } end
  local res, err = lactssl.http.request({
    method = "POST",
    url = join_url(api_base, "register"),
    headers = { ["Accept"] = "application/json" },
    json = payload,
    timeout_ms = 30000,
  })
  if err then return nil, err end
  if not res.ok then return nil, "acmedns: register failed: " .. describe(res) end
  local account, decodeErr = decode(res.body)
  if decodeErr then return nil, decodeErr end
  if type(account) ~= "table" or account.subdomain == nil then
    return nil, "acmedns: invalid register response"
  end

  local store, storeErr = lactssl.http.request({
    method = "POST",
    url = join_url(storage_base, ctx.domain),
    headers = { ["Accept"] = "application/json" },
    json = account,
    timeout_ms = 30000,
  })
  if storeErr then return nil, storeErr end
  if store.status ~= 201 then
    return nil, "acmedns: new account created for " .. ctx.domain ..
      ". Add this CNAME to your DNS zone and retry: " ..
      string.gsub(challenge.fqdn, "%.$", "") .. " CNAME " .. tostring(account.fulldomain)
  end
  return account
end

function plugin.present(ctx)
  local api_base, err = credentials(ctx)
  if err then return nil, err end
  local cfg = ctx.config or {}
  local storage_base = lactssl.cfg.string(cfg, "acme_dns_storage_base_url", "")

  local challenge = lactssl.record.get(ctx)

  local account, fetchErr = fetch_account(storage_base, ctx.domain)
  if fetchErr then return nil, fetchErr end
  if not account then
    account, err = register_account(ctx, api_base, storage_base, challenge)
    if err then return nil, err end
  end

  local res, httpErr = lactssl.http.request({
    method = "POST",
    url = join_url(api_base, "update"),
    headers = {
      ["Accept"] = "application/json",
      ["X-Api-User"] = tostring(account.username or ""),
      ["X-Api-Key"] = tostring(account.password or ""),
    },
    json = { subdomain = account.subdomain, txt = challenge.value },
    timeout_ms = 30000,
  })
  if httpErr then return nil, httpErr end
  if not res.ok then return nil, "acmedns: update failed: " .. describe(res) end
  return true
end

-- acme-dns has no record removal API; stale TXT records are expected.
function plugin.cleanup(_)
  return true
end

return plugin
