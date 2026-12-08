-- lactssl-plugin-files: {"i18n.json":"a54cfbf60a69a13981ea96c48781cedd96f4abf0f2530baa09ef5f03415fe257","plugin.json":"754abeddc13aa51abccf83a8facb6f8e514e0d6f9624668d63a4bed84f397fd3"}
local plugin = {}

plugin.manifest = {
  schema = "lactssl.plugin/v2",
  kind = "dns",
  id = "primedns",
  name = "PrimeDNS",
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
            key = "primedns_api_key",
            label = "API key",
            required = true,
            secret = true,
            type = "password",
          },
        },
        id = "primedns",
        name = "PrimeDNS",
      },
    },
  },
}

local BASE_URL = "https://api.primedns.net/v1"

local function trim(value) return lactssl.util.trim(tostring(value or "")) end
local function strip_dot(value) return (string.gsub(trim(value), "%.$", "")) end
local function lower(value) return string.lower(tostring(value or "")) end

local function fail(prefix, response)
  local body = lactssl.util.truncate_utf8(trim(response and response.body or ""), 300)
  return nil, prefix .. ": HTTP " .. tostring(response and response.status or 0) .. " " .. body
end

local function request(client, method, payload)
  return lactssl.http.request({
    method = method,
    url = BASE_URL .. "/dns/acme-challenge",
    headers = { ["Accept"] = "application/json", ["X-Api-Key"] = client.apiKey },
    json = payload,
    timeout_ms = 30000,
  })
end

function plugin.present(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local apiKey = lactssl.cfg.string(ctx.config or {}, "primedns_api_key", "")
  if apiKey == "" then return nil, "primedns API key is required" end

  local challenge = lactssl.record.get(ctx)
  local response, err = request({ apiKey = apiKey }, "POST", {
    name = strip_dot(challenge.fqdn),
    value = challenge.value,
  })
  if err then return nil, err end
  if not response.ok then return fail("primedns add TXT record failed", response) end
  return true
end

function plugin.cleanup(ctx)
  if lactssl.record.is_cname(ctx) then return nil, "CNAME record is not supported by this DNS provider" end
  local apiKey = lactssl.cfg.string(ctx.config or {}, "primedns_api_key", "")
  if apiKey == "" then return nil, "primedns API key is required" end

  local challenge = lactssl.record.get(ctx)
  local response, err = request({ apiKey = apiKey }, "DELETE", {
    name = strip_dot(challenge.fqdn),
    value = challenge.value,
  })
  if err then return nil, err end
  if response.status == 404 or response.status == 410 then return true end
  if not response.ok then
    local body = lower(response.body or "")
    if string.find(body, "not found", 1, true) or string.find(body, "not_found", 1, true) then
      return true
    end
    return fail("primedns remove TXT record failed", response)
  end
  return true
end

return plugin
